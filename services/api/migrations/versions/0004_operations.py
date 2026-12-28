"""Persist the project rotation, queue ownership and operator inbox."""
from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    timestamp = sa.DateTime(timezone=True)
    op.add_column("projects", sa.Column("next_check_at", timestamp))
    op.add_column("projects", sa.Column("interval_minutes", sa.Integer))
    op.add_column("projects", sa.Column("priority_alerts", sa.Boolean, nullable=False, server_default=sa.false()))
    op.create_index("ix_projects_next_check_at", "projects", ["next_check_at"])
    op.execute("UPDATE projects SET next_check_at = CURRENT_TIMESTAMP WHERE status = 'active'")
    op.add_column("background_jobs", sa.Column("lease_id", sa.String(36)))
    op.add_column("background_jobs", sa.Column("lease_until", timestamp))
    op.add_column("background_jobs", sa.Column("last_error", sa.String(160)))
    op.create_table(
        "inbox_items",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), nullable=False, index=True),
        sa.Column("event_key", sa.String(100), nullable=False),
        sa.Column("title", sa.String(260), nullable=False),
        sa.Column("body", sa.Text, nullable=False),
        sa.Column("incident_id", sa.String(36), sa.ForeignKey("incidents.id")),
        sa.Column("created_at", timestamp, nullable=False),
        sa.Column("read_at", timestamp),
        sa.UniqueConstraint("tenant_id", "event_key", name="uq_inbox_event"),
    )


def downgrade():
    raise RuntimeError("Restore a verified pre-upgrade backup to preserve job and inbox history.")
