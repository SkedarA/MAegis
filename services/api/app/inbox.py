"""Local-only daily digest and opt-in priority notifications."""
from sqlalchemy import func, select

from .findings import FINAL
from .models import InboxItem, Incident, IncidentStatus, Investigation, Project, ProtectedBrand, Severity, utcnow
from .project_scope import tenant_lock


def deliver_inbox(db, tenant, now=None):
    now = now or utcnow()
    tenant_lock(db, tenant)
    key = "digest:" + now.date().isoformat()
    if not db.scalar(select(InboxItem.id).where(InboxItem.tenant_id == tenant, InboxItem.event_key == key)):
        new = db.scalar(select(func.count()).select_from(Incident).where(
            Incident.tenant_id == tenant, Incident.status == IncidentStatus.NEW))
        cases = db.scalar(select(func.count()).select_from(Investigation).where(
            Investigation.tenant_id == tenant, Investigation.status == "open"))
        issues = db.scalar(select(func.count()).select_from(Project).where(
            Project.tenant_id == tenant, Project.status == "active",
            Project.check_state.in_(["degraded", "no_sources"])))
        db.add(InboxItem(tenant_id=tenant, event_key=key, title="Daily digest · " + now.date().isoformat(),
                         body=f"{new} new findings · {cases} open investigations · {issues} projects with check issues",
                         created_at=now))

    seen = select(InboxItem.incident_id).where(InboxItem.tenant_id == tenant, InboxItem.incident_id.is_not(None))
    rows = db.execute(select(Incident, Project.name).select_from(Incident).join(ProtectedBrand).join(Project).where(
        Incident.tenant_id == tenant, ProtectedBrand.tenant_id == tenant, Project.tenant_id == tenant,
        Project.priority_alerts.is_(True), Project.status == "active", Incident.status.not_in(FINAL),
        Incident.severity.in_([Severity.HIGH, Severity.CRITICAL]), Incident.id.not_in(seen),
    ).order_by(Incident.created_at.desc(), Incident.id).limit(100))
    for item, name in rows:
        db.add(InboxItem(tenant_id=tenant, event_key="priority:" + item.id, incident_id=item.id,
                         title=item.severity.value.title() + " priority · " + name,
                         body=item.domain, created_at=now))
    db.commit()
