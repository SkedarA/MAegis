"""Owner-only recovery, local notices and portable review records."""
import csv
import io
import json

from fastapi import APIRouter, HTTPException, Query
from fastapi.encoders import jsonable_encoder
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import func, select

from .investigations import detail
from .models import (
    AuditEvent, BackgroundJob, InboxItem, Incident, InvestigationFinding, utcnow,
)
from .project_routes import Database, Owner, owned_brand

router = APIRouter(prefix="/api/v1")


@router.get("/inbox")
def inbox(db: Database, owner: Owner, page: int = Query(1, ge=1)):
    scope = InboxItem.tenant_id == owner.tenant_id
    unread = db.scalar(select(func.count()).select_from(InboxItem).where(scope, InboxItem.read_at.is_(None)))
    rows = list(db.scalars(select(InboxItem).where(scope)
                           .order_by(InboxItem.created_at.desc(), InboxItem.id).offset(25 * (page - 1)).limit(26)))
    return {"unread": unread, "more": len(rows) > 25, "items": [
        dict(id=row.id, title=row.title, body=row.body, incident_id=row.incident_id,
             created_at=row.created_at, read_at=row.read_at) for row in rows[:25]
    ]}


@router.post("/inbox/{item_id}/read")
def read_item(item_id: str, db: Database, owner: Owner):
    item = db.scalar(select(InboxItem).where(InboxItem.id == item_id, InboxItem.tenant_id == owner.tenant_id))
    if not item:
        raise HTTPException(404, "Notification not found")
    item.read_at = item.read_at or utcnow()
    db.commit()
    return {"id": item_id}


@router.get("/jobs")
def jobs(db: Database, owner: Owner, page: int = Query(1, ge=1)):
    scope = (BackgroundJob.tenant_id == owner.tenant_id, BackgroundJob.job_type == "enrich_domain")
    oldest = db.scalar(select(func.min(BackgroundJob.created_at)).where(*scope, BackgroundJob.status == "queued"))
    failed = list(db.scalars(select(BackgroundJob).where(*scope, BackgroundJob.status == "failed")
                             .order_by(BackgroundJob.created_at.desc(), BackgroundJob.id)
                             .offset((page - 1) * 25).limit(26)))
    return {"oldest_queued_at": oldest, "more": len(failed) > 25, "failed": [
        dict(id=row.id, domain=row.payload.get("domain"), attempts=row.attempts,
             last_error=row.last_error, created_at=row.created_at) for row in failed[:25]
    ]}


@router.post("/jobs/{job_id}/retry")
def retry_job(job_id: str, db: Database, owner: Owner):
    job = db.scalar(select(BackgroundJob).where(
        BackgroundJob.tenant_id == owner.tenant_id, BackgroundJob.id == job_id,
        BackgroundJob.job_type == "enrich_domain").with_for_update())
    if not job:
        raise HTTPException(404, "Job not found")
    if job.status != "failed":
        raise HTTPException(409, "Only failed jobs can be retried")
    db.add(AuditEvent(tenant_id=owner.tenant_id, actor=owner.subject, resource_type="job",
                      resource_id=job_id, action="job.retry", payload={"attempts": job.attempts}))
    job.status, job.attempts, job.run_after = "queued", 0, utcnow()
    job.lease_id = job.lease_until = job.last_error = None
    db.commit()
    return {"id": job_id, "status": "queued"}


def attachment(name):
    return {"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff"}


@router.get("/investigations/{case_id}/report")
def report(case_id: str, db: Database, owner: Owner):
    case = detail(case_id, db, owner)
    case.pop("version")
    record = dict(format="maegis.case.v1", exported_at=utcnow(), exported_by=owner.email, investigation=case)
    return Response(json.dumps(jsonable_encoder(record), ensure_ascii=False, indent=2),
                    media_type="application/json", headers=attachment(f"investigation-{case_id}.json"))


def csv_cell(value):
    if not isinstance(value, str):
        return value
    if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")):
        return "'" + value
    return value


@router.get("/projects/{project_id}/export")
def export_project(project_id: str, db: Database, owner: Owner):
    brand = owned_brand(db, owner, project_id)
    name = brand.project.name
    rows = db.execute(select(Incident, InvestigationFinding.investigation_id).outerjoin(
        InvestigationFinding, (InvestigationFinding.incident_id == Incident.id) & InvestigationFinding.active.is_(True)
    ).where(Incident.tenant_id == owner.tenant_id, Incident.brand_id == brand.id)
        .order_by(Incident.created_at, Incident.id).execution_options(yield_per=250))

    def stream():
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer)
        writer.writerow(["project_id", "project", "finding_id", "domain", "status", "risk_score",
                         "calculated_severity", "severity", "assigned_to", "rationale",
                         "open_investigation_id", "created_at_utc", "updated_at_utc"])
        yield "\ufeff" + buffer.getvalue()
        for row, linked in rows:
            buffer.seek(0)
            buffer.truncate()
            writer.writerow(map(csv_cell, [
                project_id, name, row.id, row.domain, row.status.value, row.risk_score, row.calculated_severity,
                row.severity.value, row.assigned_to, row.decision_rationale, linked,
                row.created_at.isoformat(), row.updated_at.isoformat(),
            ]))
            yield buffer.getvalue()

    return StreamingResponse(stream(), media_type="text/csv", headers=attachment(f"project-{project_id}.csv"))
