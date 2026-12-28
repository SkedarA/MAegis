"""Validation and lifecycle rules shared by project and legacy brand routes."""
import ipaddress

from fastapi import HTTPException
from sqlalchemy import select, text

from .config import get_settings
from .domain_names import COMPOUND_SUFFIXES, PLATFORM_SUFFIXES, normalize_domain
from .models import Project, ProtectedBrand, new_id, utcnow


def tenant_lock(db, tenant):
    # Serialize overlapping scope edits, including concurrent first-project creation.
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:tenant))"), {"tenant": tenant})


def initial_scan(status):
    if status == "active" and get_settings().desktop_monitor:
        return {"id": new_id(), "saved": "queued", "reports": "queued",
                "certificates": "queued", "daily": "queued"}
    return None


def new_project(tenant, name, status):
    return Project(tenant_id=tenant, name=name, status=status, initial_scan=initial_scan(status),
                   check_state="queued" if status == "active" else "idle",
                   next_check_at=utcnow() if status == "active" else None)


def set_status(brand, status, *, scope_changed=False):
    project = brand.project
    if status != project.status or scope_changed:
        project.initial_scan = initial_scan(status)
        project.check_token = new_id()
        project.next_check_at = utcnow() if status == "active" else None
        project.check_state = "queued" if status == "active" else "idle"
        if scope_changed:
            project.last_success_at = None
    project.status = status
    project.updated_at = utcnow()
    brand.monitoring_enabled = status == "active"


def official_domain(raw):
    value = raw.strip().lower().removesuffix(".")
    if not value or value.endswith(".") or any(c in value for c in "/@?#:*%"):
        raise ValueError
    ascii_name = normalize_domain(value)[0]
    if ascii_name in PLATFORM_SUFFIXES or ascii_name in COMPOUND_SUFFIXES:
        raise ValueError
    if "." not in ascii_name or ascii_name.split(".")[-1].isdigit():
        raise ValueError
    try:
        ipaddress.ip_address(ascii_name)
    except ValueError:
        return ascii_name
    raise ValueError


def preview_domains(db, tenant, values, exclude=None):
    if len(values) > 500:
        raise HTTPException(422, "Use at most 500 entries per project")
    scope = select(Project.name, ProtectedBrand.official_domains).join(
        ProtectedBrand, Project.id == ProtectedBrand.project_id
    ).where(Project.tenant_id == tenant, ProtectedBrand.tenant_id == tenant)
    if exclude:
        scope = scope.where(Project.id != exclude)
    others = [(name, d) for name, domains in db.execute(scope) for d in domains]
    unique, issues, shared = {}, [], []
    for raw in values:
        try:
            domain = official_domain(raw)
        except ValueError:
            issues.append({"value": raw, "reason": "invalid"})
            continue
        if domain in unique:
            issues.append({"value": raw, "reason": "duplicate"})
            continue
        unique[domain] = None
        for name, other in others:
            if domain == other or domain.endswith("." + other) or other.endswith("." + domain):
                shared.append({"domain": domain, "project": name, "other": other})
    for domain in unique:
        if any(domain.endswith("." + other) for other in unique):
            issues.append({"value": domain, "reason": "covered by parent"})
    return {"domains": list(unique), "issues": issues, "shared": shared}


def validate_scope(preview, confirmed):
    if any(item["reason"] == "invalid" for item in preview["issues"]):
        raise HTTPException(422, "Correct the invalid domains and review the scope again")
    if preview["shared"] and not confirmed:
        raise HTTPException(409, "Confirm the shared domain scope before saving")
    return preview["domains"]
