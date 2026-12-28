"""Project-scoped import and replay of saved observations under today's detector."""
import base64
from datetime import datetime, timezone
from hashlib import sha256

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select

from .config import get_settings
from .campaigns import pattern_for
from .project_scope import official_domain, tenant_lock
from .markets import market_keywords, review_context
from .detection import DETECTOR_VERSION, analyze_domain, canonical_brand, normalize_domain
from .incident_policy import combined_title_evidence, BRAND_SIGNALS, INCIDENT_MIN_SCORE, assess_observation, should_create_incident
from .models import Incident, Observation, SourceConnector, utcnow
from .candidate_schedule import brand_checkpoint, with_brand_checkpoint
from .visual import VisualSimilarity, fingerprint, scope_key
from .security import require_administrator
from .project_routes import Database, OPEN, Owner, owned_brand, record

router = APIRouter(prefix="/api/v1")


def _utc(value):
    return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _identity(brand, domain):
    try:
        ascii_name, display = normalize_domain(domain)
    except ValueError:
        return domain, None
    return display, analyze_domain(ascii_name, display, brand.name, brand.official_domains, keywords=market_keywords(brand))


@router.get("/projects/{project_id}/observations")
def observations(project_id: str, db: Database, owner: Owner, after: str = Query("", max_length=253),
                 through: datetime | None = None, size: int = Query(100, ge=1, le=200)):
    """Page by distinct hostname so a busy domain never splits across two batches."""
    brand = owned_brand(db, owner, project_id)
    cutoff = _utc(through) if through else utcnow()
    scope = (Observation.tenant_id == owner.tenant_id, Observation.brand_id == brand.id,
             Observation.observed_at <= cutoff)
    names = select(Observation.domain).where(*scope).distinct().order_by(Observation.domain)
    if after:
        names = names.where(Observation.domain > after)
    domains = list(db.scalars(names.limit(size + 1)))
    cursor = domains[size - 1] if len(domains) > size else None
    domains = domains[:size]
    findings = {}
    for domain, finding_id, status in db.execute(select(Incident.domain, Incident.id, Incident.status).where(
        Incident.tenant_id == owner.tenant_id, Incident.brand_id == brand.id, Incident.domain.in_(domains)
    ).order_by(OPEN.desc(), Incident.created_at.desc(), Incident.id)):
        findings.setdefault(domain, {"id": finding_id, "status": status.value})

    identities = {domain: _identity(brand, domain) for domain in domains}
    items = {}
    grouped = {}
    rows = select(Observation).where(
        *scope, Observation.domain.in_(domains)
    ).order_by(Observation.domain, Observation.observed_at.desc(), Observation.id).execution_options(yield_per=100)
    for row in db.scalars(rows):
        domain, source, observed_at, payload = row.domain, row.source, row.observed_at, row.raw_payload
        grouped.setdefault(domain, []).append(row)
        display, base = identities[domain]
        observed_at = _utc(observed_at)
        item = items.setdefault(domain, {
            "domain": domain, "display": display, "finding": findings.get(domain),
            "mentions": set(), "titles": [], "sources": set(), "count": 0, "last_seen": observed_at, "score": None, "partial": False,
            "match": "invalid", "reasons": ["Stored hostname could not be normalized"],
        })
        item["sources"].add(source)
        item["count"] += 1
        if not isinstance(payload, dict):
            item["partial"] = True
            payload = {}
        for field, location in (("title_brand", "Page title"), ("path_brand", "URL path")):
            if source in {"urlscan", "urlscan_titles"} and payload.get(field) == brand.canonical_name:
                item["mentions"].add(location)
        if payload.get("title_brand") == brand.canonical_name and isinstance(payload.get("title_context"), dict):
            item["titles"].append(payload["title_context"])
        if base is None:
            continue
        try:
            result = assess_observation(base, payload, at=observed_at, brand=brand, domain=domain, source=source)
        except (ValueError, TypeError, AttributeError, OverflowError):
            # A malformed legacy payload should not hide a domain or the rest of the batch.
            item["partial"] = True
            result = assess_observation(base, {})
        names_seen = {s.name for s in base}
        if "official_allowlist" in names_seen:
            match = "official"
        elif should_create_incident(brand.canonical_name, result.contributions, result.score):
            match = "alert"
        elif names_seen & BRAND_SIGNALS or "possible_brand_fragment" in names_seen or item["mentions"]:
            match = "possible"
        else:
            match = "other"
        # Favor an alerting observation, then the highest individual score. Preserve ties by recency.
        if item["score"] is None or (match == "alert", result.score) > (item["match"] == "alert", item["score"]):
            item.update(score=result.score, match=match, reasons=[s.explanation for s in result.contributions],
                        score_source=source, scored_observation_at=observed_at)
    for item in items.values():
        domain = item["domain"]
        base = identities[domain][1]
        if base is not None and item["match"] in ("possible", "other"):
            combined = combined_title_evidence(base, brand, domain, grouped[domain])
            if combined:
                scored, (primary, supporting) = combined
                item.update(score=scored.score, match="alert", reasons=[s.explanation for s in scored.contributions],
                            score_source=" + ".join(dict.fromkeys([primary.source, supporting.source])),
                            scored_observation_at=max(_utc(primary.observed_at), _utc(supporting.observed_at)))
        item.update(review_context(brand.project, item["domain"], item["sources"], item.pop("titles")))
        pattern = pattern_for(brand, domain) if base is not None else None
        if pattern:
            item["campaign_pattern"] = pattern.label
            if pattern.basis:
                item["notes"].append(pattern.basis)
        mentions = sorted(item.pop("mentions"))
        compact = canonical_brand(item["display"])
        eligible = item["match"] not in ("invalid", "official") and (
            bool(mentions) or item["match"] in ("possible", "alert"))
        item["no_brand"] = bool(eligible and brand.canonical_name and brand.canonical_name not in compact)
        item["no_keywords"] = item["no_brand"] and not any(
            term and term in compact for term in map(canonical_brand, brand.keywords))
        if mentions and eligible:
            item["tags"].extend(mentions)
            item["notes"].append("Brand mention in public scan metadata (" + ", ".join(mentions) + "). Verify the relationship before acting.")
            if item["match"] == "other":
                item["match"] = "possible"
        if "screenshot_review" in item["sources"]:
            item["tags"].append("Screenshot evidence")
        if "visual_similarity" in item["sources"]:
            item["tags"].append("Visual match")
        if item["no_brand"]:
            item["tags"].append("No brand in hostname")
            if item["no_keywords"]:
                item["tags"].append("No project keywords")
            if not mentions and not {"visual_similarity", "screenshot_review"}.intersection(item["sources"]):
                item["tags"].append("Name similarity")
        item["sources"] = sorted(item["sources"])
    return {"market": brand.project.market, "desktop": get_settings().desktop, "project": brand.project.name, "brand_id": brand.id, "status": brand.project.status,
            "visual_monitor": get_settings().desktop_monitor, "visual_reference": reference_label(db, brand),
            "version": DETECTOR_VERSION, "threshold": INCIDENT_MIN_SCORE, "through": cutoff,
            "next": cursor, "items": list(items.values())}


class ReferenceInput(BaseModel):
    # null removes the override and restores automatic archive selection.
    image: str | None = Field(max_length=7_000_000)


def visual_state(db, brand):
    return db.scalar(select(SourceConnector).where(
        SourceConnector.tenant_id == brand.tenant_id, SourceConnector.connector_type == VisualSimilarity.name))


def reference_label(db, brand):
    state = visual_state(db, brand)
    if state:
        checkpoint = brand_checkpoint(state.checkpoint, brand.id)
        if checkpoint.get("scope") == scope_key(brand):
            return checkpoint.get("reference_label")


@router.post("/projects/{project_id}/visual-reference")
def visual_reference(project_id: str, payload: ReferenceInput, db: Database, owner: Owner):
    require_administrator(owner)
    if not get_settings().desktop_monitor:
        raise HTTPException(409, "Visual monitoring requires desktop monitoring mode")
    ref = None
    if payload.image is not None:
        try:
            ref = fingerprint(base64.b64decode(payload.image, validate=True))
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
    tenant_lock(db, owner.tenant_id)
    brand = owned_brand(db, owner, project_id)
    if brand.project.status not in ("active", "paused"):
        raise HTTPException(409, "Choose an active or paused project")
    state = visual_state(db, brand)
    if not state:
        state = SourceConnector(tenant_id=owner.tenant_id, connector_type=VisualSimilarity.name,
                                status="configured", enabled=True, checkpoint={})
        db.add(state)
    checkpoint = {"scope": scope_key(brand), "label": brand.name, "target": brand.canonical_name}
    if ref:
        checkpoint.update(reference=dict(ref, manual=True), reference_label="Uploaded screenshot")
    state.checkpoint = with_brand_checkpoint(state.checkpoint, brand.id, checkpoint)
    warnings = [f"{c['label']}: {c['warning']}" for c in state.checkpoint["brands"].values() if c.get("warning")]
    state.last_error = " · ".join(warnings)[:1000] or None
    if state.enabled:
        state.status = "degraded" if warnings else "configured"
    record(db, owner, brand.project, "project.visual_reference", manual=bool(ref))
    db.commit()
    return {"manual": bool(ref)}


class DomainBatch(BaseModel):
    domains: list[str] = Field(min_length=1, max_length=500)


@router.post("/projects/{project_id}/observations")
def import_domains(project_id: str, payload: DomainBatch, db: Database, owner: Owner):
    """Only store normalized hostnames. No outbound lookups or automatic accusations."""
    tenant_lock(db, owner.tenant_id)
    brand = owned_brand(db, owner, project_id)
    if brand.project.status not in ("active", "paused"):
        raise HTTPException(409, "Choose an active or paused project")
    domains = set()
    for line, value in enumerate(payload.domains, 1):
        try:
            if len(value) > 2048 or any(c.isspace() for c in value.strip()):
                raise ValueError
            domains.add(official_domain(normalize_domain(value)[0]))
        except ValueError:
            raise HTTPException(422, f"Check entry {line}. Paste one domain or URL per line. Nothing was saved.") from None
    existing = set(db.scalars(select(Observation.domain).where(
        Observation.tenant_id == owner.tenant_id, Observation.brand_id == brand.id,
        Observation.source == "local_import", Observation.domain.in_(domains))))
    for domain in sorted(domains - existing):
        db.add(Observation(tenant_id=owner.tenant_id, brand_id=brand.id, source="local_import",
                           domain=domain, raw_hash=sha256(domain.encode()).hexdigest(), raw_payload={}))
    added = len(domains - existing)
    record(db, owner, brand.project, "project.imported", added=added, count=len(payload.domains))
    db.commit()
    return {"added": added, "duplicates": len(payload.domains) - added}
