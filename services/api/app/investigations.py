"""Project-bound investigations. Finding decisions stay independent of case decisions."""
from datetime import timezone
from hashlib import sha256
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import Field, StringConstraints, model_validator
from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.exc import OperationalError

from .findings import FINAL, submit
from .infrastructure import infrastructure_campaigns
from .campaigns import campaign_key, pattern_for
from .triage import visual_campaigns
from .models import (
    AuditEvent, EvidenceItem, Incident, IncidentNote, Investigation, InvestigationFinding as Link,
    Project, ProtectedBrand, ScoreSnapshot, Severity, utcnow,
)
from .project_routes import Database, Input, Owner, owned_brand
from .project_scope import tenant_lock

router = APIRouter(prefix="/api/v1/investigations")
Note = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]
Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=260)]


class OpenCase(Input):
    project_id: str
    title: Title | None = None
    campaign: str | None = Field(default=None, min_length=64, max_length=64)
    finding_ids: list[str] = Field(default_factory=list, max_length=100)
    domain: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=2048)] | None = None
    note: Note | None = None
    investigation_id: str | None = None

    @model_validator(mode="after")
    def check_input(self):
        if self.campaign and self.domain:
            raise ValueError("Select existing campaign members")
        if bool(self.domain) == bool(self.finding_ids):
            raise ValueError("Provide either findings or a suspicious domain")
        return self


class Change(Input):
    action: Literal["note", "assign", "unassign", "review", "close", "reopen"]
    body: Note | None = None
    severity: Severity | None = None
    version: str | None = Field(default=None, max_length=64)


def event(db, owner, case, action, **data):
    case.updated_at = utcnow()
    db.add(AuditEvent(tenant_id=owner.tenant_id, actor=owner.subject, resource_type="investigation",
                      resource_id=case.id, action="investigation." + action, payload=data,
                      created_at=case.updated_at))


def owned_case(db, owner, case_id):
    case = db.scalar(select(Investigation).join(Project).where(
        Investigation.id == case_id, Investigation.tenant_id == owner.tenant_id,
        Project.tenant_id == owner.tenant_id,
    ))
    if not case:
        raise HTTPException(404, "Investigation not found")
    return case


def members(db, case, *, lock=False):
    statement = (select(Incident).join(Link).join(
        ProtectedBrand, ProtectedBrand.id == Incident.brand_id
    ).where(Link.investigation_id == case.id, Incident.tenant_id == case.tenant_id,
            ProtectedBrand.tenant_id == case.tenant_id, ProtectedBrand.project_id == case.project_id)
        .order_by(Link.linked_at, Incident.id))
    if lock:
        statement = statement.with_for_update(of=Incident, nowait=True)
    try:
        return list(db.scalars(statement))
    except OperationalError as exc:
        if getattr(exc.orig, "sqlstate", None) == "55P03":
            raise HTTPException(409, "Evidence is updating. Refresh before deciding.") from exc
        raise


def review_version(case, findings, latest):
    # Cover membership, finding decisions, case edits and the exact snapshots on screen.
    parts = [case.updated_at.isoformat()]
    for row in findings:
        snap = latest.get(row.id)
        parts.extend([row.id, row.updated_at.isoformat(), snap.id if snap else ""])
    return sha256("/".join(parts).encode()).hexdigest()


def active_links(db, ids):
    return dict(db.execute(select(Link.incident_id, Link.investigation_id).where(
        Link.incident_id.in_(ids), Link.active.is_(True)
    )).all())


@router.post("")
def open_investigation(payload: OpenCase, db: Database, owner: Owner):
    tenant_lock(db, owner.tenant_id)
    brand = owned_brand(db, owner, payload.project_id)
    if brand.project.status in ("archived", "draft"):
        raise HTTPException(409, "Choose an active or paused project")
    if payload.domain:
        findings = [submit(db, owner, brand, payload.domain)]
    else:
        findings = list(db.scalars(select(Incident).where(
            Incident.id.in_(payload.finding_ids), Incident.tenant_id == owner.tenant_id,
            Incident.brand_id == brand.id,
        ).order_by(Incident.domain, Incident.id)))
        if len(findings) != len(set(payload.finding_ids)):
            raise HTTPException(422, "All findings must belong to this project")
    ids = [row.id for row in findings]
    linked = active_links(db, ids)
    if payload.campaign:
        rows = db.execute(select(Incident.id, Incident.brand_id, Incident.domain, Incident.status.not_in(FINAL))
                          .where(Incident.tenant_id == owner.tenant_id, Incident.brand_id == brand.id)).all()
        visual_ids = next((set(members) for group, members in visual_campaigns(
            db, owner.tenant_id, {brand.id: brand}, rows) if group["key"] == payload.campaign), set())
        infra_ids = next((set(members) for group, members in infrastructure_campaigns(
            db, owner.tenant_id, {brand.id: brand}, rows) if group["key"] == payload.campaign), set())
        for finding in findings:
            match = pattern_for(brand, finding.domain)
            named = match and campaign_key(brand.project_id, match.label) == payload.campaign
            if ((not named and finding.id not in visual_ids and finding.id not in infra_ids)
                    or finding.status in FINAL or finding.id in linked):
                raise HTTPException(409, "Campaign membership or status changed. Refresh the queue before linking.")
    targets = set(linked.values())
    if payload.investigation_id:
        targets.add(payload.investigation_id)
    if len(targets) > 1:
        raise HTTPException(409, "Selected findings already belong to different open investigations")
    if targets:
        case = owned_case(db, owner, targets.pop())
        if case.project_id != brand.project_id or case.status != "open":
            raise HTTPException(409, "Select an open investigation in the same project")
        if not payload.investigation_id and len(linked) != len(ids):
            raise HTTPException(409, "Some findings are already linked. Choose Add to existing to confirm.")
    else:
        case = Investigation(tenant_id=owner.tenant_id, project_id=brand.project_id,
                             title=payload.title or findings[0].domain)
        db.add(case)
        db.flush()
        event(db, owner, case, "opened", title=case.title)
    added = [id_ for id_ in ids if id_ not in linked]
    if added:
        db.add_all(Link(investigation_id=case.id, incident_id=id_) for id_ in added)
        event(db, owner, case, "linked", finding_ids=added)
    if payload.note:
        event(db, owner, case, "note", body=payload.note)
    db.commit()
    return {"id": case.id, "added": len(added)}


@router.patch("/{case_id}")
def change(case_id: str, payload: Change, db: Database, owner: Owner):
    tenant_lock(db, owner.tenant_id)
    case = owned_case(db, owner, case_id)
    action = payload.action
    if action == "note":
        if not payload.body:
            raise HTTPException(422, "Write a note")
        event(db, owner, case, action, body=payload.body)
    elif action in ("assign", "unassign"):
        before = case.assigned_to
        case.assigned_to = owner.email if action == "assign" else None
        event(db, owner, case, action, previous=before, assigned_to=case.assigned_to)
    else:
        if not payload.body or len(payload.body) < 5:
            raise HTTPException(422, "Provide a reason of at least five characters")
        if (case.status == "closed") != (action == "reopen"):
            raise HTTPException(409, "Investigation status changed. Refresh and retry.")
        # A concurrent score update should never silently become part of this review.
        findings = members(db, case, lock=True)
        cutoff = utcnow()
        if payload.version:
            latest = {}
            for snap in db.scalars(select(ScoreSnapshot).where(
                ScoreSnapshot.incident_id.in_([f.id for f in findings])
            ).order_by(ScoreSnapshot.created_at, ScoreSnapshot.id)):
                latest[snap.incident_id] = snap
            if payload.version != review_version(case, findings, latest):
                raise HTTPException(409, "This investigation changed. Refresh and review the updates before saving.")
        if action == "reopen":
            brand = owned_brand(db, owner, case.project_id)
            if brand.project.status in ("archived", "draft"):
                raise HTTPException(409, "Restore the project before reopening")
            if active_links(db, [row.id for row in findings]):
                raise HTTPException(409, "A linked finding belongs to another open investigation")
        previous = case.status
        if action != "review":
            case.status = "closed" if action == "close" else "open"
            db.execute(update(Link).where(Link.investigation_id == case.id).values(active=case.status == "open"))
        if "severity" in payload.model_fields_set:
            case.severity_override = payload.severity.value if payload.severity else None
        case.reviewed_at = cutoff
        event(db, owner, case, action, body=payload.body, previous_status=previous, status=case.status,
              previous_rationale=case.rationale, severity=case.severity_override)
        case.rationale = payload.body
    db.commit()
    return {"id": case.id, "status": case.status}


def summary(case, project_name, count, latest):
    return dict(id=case.id, title=case.title, status=case.status, assigned_to=case.assigned_to,
                project_id=case.project_id, project_name=project_name, severity_override=case.severity_override,
                rationale=case.rationale, reviewed_at=case.reviewed_at, updated_at=case.updated_at,
                count=count, needs_review=bool(case.reviewed_at and latest and latest > case.reviewed_at))


@router.get("")
def search(db: Database, owner: Owner, project_id: str | None = None, finding_id: str | None = None,
           domain: str | None = Query(None, max_length=253),
           query: str = Query("", max_length=200), status: Literal["open", "closed"] | None = None):
    scope = [Investigation.tenant_id == owner.tenant_id, Project.tenant_id == owner.tenant_id,
             Incident.tenant_id == owner.tenant_id, ProtectedBrand.tenant_id == owner.tenant_id,
             ProtectedBrand.project_id == Investigation.project_id]
    if project_id:
        owned_brand(db, owner, project_id)
        scope.append(Investigation.project_id == project_id)
    if status:
        scope.append(Investigation.status == status)
    if finding_id:
        scope.append(Investigation.id.in_(select(Link.investigation_id).where(Link.incident_id == finding_id)))
    if domain:
        matching = select(Link.investigation_id).join(Incident).where(
            Incident.tenant_id == owner.tenant_id, Incident.domain == domain.lower().rstrip("."))
        scope.append(Investigation.id.in_(matching))
    if query.strip():
        term = query.strip().lower()
        match = select(Link.investigation_id).join(Incident).where(
            Incident.tenant_id == owner.tenant_id, func.lower(Incident.domain).contains(term, autoescape=True))
        scope.append(or_(func.lower(Investigation.title).contains(term, autoescape=True),
                         func.lower(Project.name).contains(term, autoescape=True), Investigation.id.in_(match)))
    rows = db.execute(select(
        Investigation, Project.name, func.count(func.distinct(Link.incident_id)),
        func.max(ScoreSnapshot.created_at), func.max(Link.linked_at)
    ).select_from(Investigation).join(Project).join(Link).join(Incident).join(ProtectedBrand)
        .outerjoin(ScoreSnapshot).where(*scope).group_by(Investigation.id, Project.name)
        .order_by(Investigation.updated_at.desc(), Investigation.id))
    return [summary(case, name, count, max(last or linked, linked)) for case, name, count, last, linked in rows]


@router.get("/{case_id}")
def detail(case_id: str, db: Database, owner: Owner):
    case = owned_case(db, owner, case_id)
    brand = owned_brand(db, owner, case.project_id)
    findings = members(db, case)
    ids = [row.id for row in findings]
    domains = {row.id: row.domain for row in findings}
    timeline = []

    def append(at, kind, actor, data, finding=None):
        timeline.append(dict(at=at if at.tzinfo else at.replace(tzinfo=timezone.utc), kind=kind,
                             actor=actor, data=data, domain=domains.get(finding)))

    for entry in db.scalars(select(AuditEvent).where(AuditEvent.tenant_id == owner.tenant_id, or_(
        and_(AuditEvent.resource_type == "investigation", AuditEvent.resource_id == case.id),
        and_(AuditEvent.resource_type == "incident", AuditEvent.resource_id.in_(ids),
             AuditEvent.action.in_(["incident.triaged", "incident.assigned", "incident.created",
                                    "incident.resubmitted"])),
    ))):
        data = dict(entry.payload)
        if entry.action == "investigation.linked":
            data["domains"] = [domains[i] for i in data["finding_ids"] if i in domains]
        append(entry.created_at, entry.action, entry.actor, data, entry.resource_id)
    for note in db.scalars(select(IncidentNote).where(
        IncidentNote.tenant_id == owner.tenant_id, IncidentNote.incident_id.in_(ids)
    )):
        append(note.created_at, "incident.note", note.author_email, {"body": note.body}, note.incident_id)
    for item in db.scalars(select(EvidenceItem).where(
        EvidenceItem.tenant_id == owner.tenant_id, EvidenceItem.incident_id.in_(ids)
    )):
        append(item.collected_at, "evidence", item.source, dict(id=item.id, type=item.evidence_type,
                                                               hash=item.raw_hash), item.incident_id)
    baseline, latest = {}, {}
    for snap in db.scalars(select(ScoreSnapshot).where(ScoreSnapshot.incident_id.in_(ids))
                           .order_by(ScoreSnapshot.created_at, ScoreSnapshot.id)):
        append(snap.created_at, "score", snap.data["source"], snap.data, snap.incident_id)
        latest[snap.incident_id] = snap
        if case.reviewed_at and snap.created_at <= case.reviewed_at:
            baseline[snap.incident_id] = snap
    linked = db.scalar(select(func.max(Link.linked_at)).where(Link.investigation_id == case.id))
    last = max([s.created_at for s in latest.values()] + [linked or case.created_at])
    result = summary(case, brand.project.name, len(ids), last)
    result["version"] = review_version(case, findings, latest)
    result["findings"] = [
        dict(id=row.id, domain=row.domain, status=row.status, score=row.risk_score, severity=row.severity,
             calculated_severity=row.calculated_severity, severity_override=row.severity_override,
             rationale=row.decision_rationale,
             latest=latest[row.id].data if row.id in latest else None,
             reviewed=baseline[row.id].data if row.id in baseline else None)
        for row in findings
    ]
    result["timeline"] = sorted(timeline, key=lambda e: e["at"], reverse=True)
    return result
