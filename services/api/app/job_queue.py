"""Short claims and fenced completion. A lost claim cannot commit evidence."""
from datetime import timedelta

from sqlalchemy import and_, or_, select, update

from .models import BackgroundJob as Job, new_id, utcnow

MAX_ATTEMPTS = 3
LEASE_SECONDS = 180


def claim(db, tenant, now=None):
    now = now or utcnow()
    eligible = [
        Job.tenant_id == tenant, Job.job_type == "enrich_domain",
        or_(and_(Job.status == "queued", Job.run_after <= now),
            and_(Job.status == "running", or_(Job.lease_until.is_(None), Job.lease_until <= now))),
    ]
    db.execute(update(Job).execution_options(synchronize_session="fetch").where(*eligible, Job.attempts >= MAX_ATTEMPTS).values(
        status="failed", lease_id=None, lease_until=None, last_error="Attempt limit reached after interruption"
    ))
    job = db.scalar(select(Job).where(*eligible, Job.attempts < MAX_ATTEMPTS)
                    .order_by(Job.run_after, Job.created_at, Job.id).limit(1).with_for_update(skip_locked=True))
    if job is not None:
        if job.status == "running":
            job.last_error = "Previous claim expired"
        job.status = "running"
        job.attempts += 1
        job.lease_id = new_id()
        job.lease_until = now + timedelta(seconds=LEASE_SECONDS)
    db.commit()
    return job


def finish(db, tenant, job_id, lease, attempts, *, error=None, now=None):
    now = now or utcnow()
    changes = dict(status="complete", lease_id=None, lease_until=None, last_error=None)
    if error is not None:
        db.rollback()
        # Exception messages may contain URLs or credentials. Store only the exception class.
        changes.update(status="failed" if attempts >= MAX_ATTEMPTS else "queued",
                       run_after=now + timedelta(seconds=30 * 2 ** (attempts - 1)),
                       last_error=type(error).__name__[:160])
    result = db.execute(update(Job).where(
        Job.id == job_id, Job.tenant_id == tenant, Job.status == "running",
        Job.lease_id == lease, Job.lease_until > now,
    ).values(**changes).execution_options(synchronize_session=False))
    if result.rowcount != 1:
        db.rollback()
        return False
    db.commit()
    return True
