"""The durable due time is also the rotation cursor. No process-local state."""
from datetime import timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import contains_eager

from .models import Project, ProtectedBrand


def due_brands(db, settings, now):
    return list(db.scalars(select(ProtectedBrand).join(Project).options(contains_eager(ProtectedBrand.project)).where(
        Project.tenant_id == settings.tenant_id, Project.status == "active",
        ProtectedBrand.tenant_id == settings.tenant_id, ProtectedBrand.monitoring_enabled.is_(True),
        or_(Project.next_check_at.is_(None), Project.next_check_at <= now),
    ).order_by((Project.check_state == "queued").desc(), Project.next_check_at.asc().nulls_first(),
               Project.updated_at, Project.id)
        .limit(max(0, settings.discovery_brand_batch_size))))


def next_check(project, settings, now):
    seconds = max(1, settings.discovery_poll_interval_seconds, (project.interval_minutes or 0) * 60)
    return now + timedelta(seconds=seconds)
