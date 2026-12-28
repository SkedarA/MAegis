"""Shared finding identity, immutable score history and manual submission events."""
from fastapi import HTTPException
from sqlalchemy import case, select, text

from .config import get_settings
from .markets import market_keywords
from .incident_policy import CERTIFICATE_SOURCES, assess_observation, combined_title_evidence, should_create_incident
from .detection import DETECTOR_VERSION, analyze_domain, normalize_domain
from .models import (
    AuditEvent, BackgroundJob, Candidate, EvidenceItem, Incident, IncidentStatus,
    Observation, ScoreContribution, ScoreSnapshot, Severity, utcnow,
)
from .scoring import score_signals

FINAL = (IncidentStatus.CLOSED, IncidentStatus.FALSE_POSITIVE)


def lock_domain(db, brand, domain):
    # Also serialize the first insert, when neither candidate nor finding exists yet.
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                   {"key": f"{brand.tenant_id}/{brand.id}/{domain}"})


def resolve_finding(db, brand, domain, unicode_domain, source):
    """Call under lock_domain. Rediscovery leaves terminal decisions intact."""
    candidate = db.scalar(select(Candidate).where(
        Candidate.tenant_id == brand.tenant_id, Candidate.brand_id == brand.id, Candidate.domain == domain
    ))
    if not candidate:
        candidate = Candidate(tenant_id=brand.tenant_id, brand_id=brand.id, domain=domain,
                              unicode_domain=unicode_domain, source=source)
        db.add(candidate)
        db.flush()
    else:
        candidate.last_seen_at = utcnow()
        if candidate.unicode_domain == domain and unicode_domain != domain:
            candidate.unicode_domain = unicode_domain
    incident = db.scalar(select(Incident).where(
        Incident.candidate_id == candidate.id, Incident.tenant_id == brand.tenant_id,
        Incident.brand_id == brand.id,
    ).order_by(case((Incident.status.in_(FINAL), 1), else_=0),
               Incident.created_at.desc(), Incident.id).limit(1).with_for_update())
    if incident:
        return incident, candidate, False
    incident = Incident(tenant_id=brand.tenant_id, brand_id=brand.id, candidate_id=candidate.id,
                        domain=domain, title=f"Potential {brand.name} impersonation")
    db.add(incident)
    db.flush()
    if not get_settings().desktop:
        db.add(BackgroundJob(tenant_id=brand.tenant_id, job_type="enrich_domain",
                             payload={"incident_id": incident.id, "domain": domain}))
    return incident, candidate, True


def apply_score(db, incident, candidate, result, source):
    signals = [dict(signal=s.name, value=s.value, weight=s.weight, explanation=s.explanation)
               for s in result.contributions]
    incident.contributions = [ScoreContribution(**s) for s in signals]
    incident.calculated_severity = result.severity
    incident.severity = Severity(incident.severity_override or result.severity)
    incident.risk_score = result.score
    incident.confidence = result.confidence
    incident.summary = "; ".join(s.explanation for s in result.contributions) or "No high-risk signals detected."
    incident.detector_version = DETECTOR_VERSION
    incident.updated_at = utcnow()
    evidence = list(db.scalars(select(EvidenceItem.id).where(
        EvidenceItem.tenant_id == incident.tenant_id, EvidenceItem.incident_id == incident.id,
    ).order_by(EvidenceItem.id)))
    db.add(ScoreSnapshot(incident_id=incident.id, created_at=incident.updated_at, data=dict(
        source=source, score=result.score, confidence=result.confidence, severity=result.severity,
        detector=DETECTOR_VERSION, unicode_domain=candidate.unicode_domain, summary=incident.summary,
        contributions=signals, evidence_ids=evidence,
    )))


def submit(db, owner, brand, value):
    if brand.project.status in ("archived", "draft"):
        raise HTTPException(409, "Choose an active or paused project")
    try:
        domain, unicode_domain = normalize_domain(value)
        if "." not in domain or any(c.isspace() for c in domain):
            raise ValueError
    except ValueError as exc:
        raise HTTPException(422, "Enter a valid domain or URL") from exc
    lock_domain(db, brand, domain)
    incident, candidate, created = resolve_finding(db, brand, domain, unicode_domain, "manual_submission")
    if created:
        base = analyze_domain(domain, unicode_domain, brand.name, brand.official_domains, keywords=market_keywords(brand))
        result = score_signals(base)
        evidence = None
        rows = list(db.scalars(select(Observation).where(
            Observation.tenant_id == owner.tenant_id, Observation.brand_id == brand.id,
            Observation.domain == domain,
        ).order_by(Observation.observed_at.desc())))
        for row in rows:
            if row.source != "urlscan_titles" and row.source not in CERTIFICATE_SOURCES:
                continue
            payload = row.raw_payload
            if not isinstance(payload, dict) or (row.source == "urlscan_titles" and payload.get("title_brand") != brand.canonical_name):
                continue
            scored = assess_observation(base, payload, brand=brand, domain=domain, source=row.source)
            if row.source in CERTIFICATE_SOURCES and not any(s.name == "certificate_variant" for s in scored.contributions):
                continue
            if scored.score > result.score or (scored.score == result.score and evidence is None):
                evidence, result = row, scored
        selected = [evidence] if evidence is not None else []
        if not should_create_incident(brand.canonical_name, result.contributions, result.score):
            combined = combined_title_evidence(base, brand, domain, rows)
            if combined:
                result, selected = combined
        for item in selected:
            db.add(EvidenceItem(tenant_id=owner.tenant_id, incident_id=incident.id,
                                evidence_type="source_observation", source=item.source,
                                payload=item.raw_payload, raw_hash=item.raw_hash))
        db.flush()
        apply_score(db, incident, candidate, result, "manual_submission")
    db.add(AuditEvent(tenant_id=owner.tenant_id, actor=owner.subject, resource_type="incident",
                      resource_id=incident.id, action="incident.created" if created else "incident.resubmitted",
                      payload={"source": "manual_submission", "domain": domain, "unicode_domain": unicode_domain}))
    return incident
