from sqlalchemy import select
from sqlalchemy.orm import Session

from .brand_catalog import get_catalog
from .detection import canonical_brand
from .project_scope import new_project, preview_domains, tenant_lock, validate_scope
from .models import AuditEvent, ProtectedBrand, SourceConnector


CONNECTOR_DEFAULTS = {
    "certificate_transparency": (True, "configured"),
    "dns_candidates": (True, "configured"),
    "rdap_candidates": (True, "configured"),
    "urlscan": (True, "configured"),
    "urlhaus": (False, "unavailable"),
    "czds": (False, "credential_required"),
}


def ensure_connectors(db: Session, tenant_id: str) -> None:
    existing = set(
        db.scalars(select(SourceConnector.connector_type).where(SourceConnector.tenant_id == tenant_id)).all()
    )
    for connector_type, (enabled, status) in CONNECTOR_DEFAULTS.items():
        if connector_type not in existing:
            db.add(
                SourceConnector(
                    tenant_id=tenant_id,
                    connector_type=connector_type,
                    enabled=enabled,
                    status=status,
                )
            )


def enroll_catalog(
    db: Session,
    tenant_id: str,
    keys: list[str] | None = None,
    *,
    monitoring_enabled: bool = True,
    actor: str = "catalog-enrollment",
) -> tuple[list[ProtectedBrand], list[ProtectedBrand]]:
    tenant_lock(db, tenant_id)
    catalog = get_catalog(keys)
    # Re-running the optional seed must never edit, reactivate or recreate a
    # project after an operator has changed its protected name or scope.
    enrolled = {event.get("catalog_key") for event in db.scalars(
        select(AuditEvent.payload).where(
            AuditEvent.tenant_id == tenant_id, AuditEvent.action == "brand.catalog_enrolled"
        )
    )}
    existing = set(db.scalars(select(ProtectedBrand.canonical_name).where(
        ProtectedBrand.tenant_id == tenant_id
    )))
    created: list[ProtectedBrand] = []
    for entry in catalog:
        canonical_name = canonical_brand(entry.name)
        if entry.key in enrolled or canonical_name in existing:
            continue
        domains = validate_scope(preview_domains(db, tenant_id, entry.official_domains), False)
        brand = ProtectedBrand(
            tenant_id=tenant_id,
            project=new_project(tenant_id, entry.name, "active" if monitoring_enabled else "paused"),
            name=entry.name,
            canonical_name=canonical_name,
            official_domains=domains,
            trademarks=list(entry.trademarks),
            keywords=list(entry.keywords),
            permitted_variations=list(entry.permitted_variations),
            monitoring_enabled=monitoring_enabled,
        )
        db.add(brand)
        db.flush()
        existing.add(canonical_name)
        created.append(brand)
        db.add(
            AuditEvent(
                tenant_id=tenant_id,
                actor=actor,
                action="brand.catalog_enrolled",
                resource_type="protected_brand",
                resource_id=brand.id,
                payload={"catalog_key": entry.key, "monitoring_enabled": monitoring_enabled},
            )
        )
    ensure_connectors(db, tenant_id)
    return created, []
