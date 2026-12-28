"""Create project scopes without changing brand or incident identifiers."""
from uuid import uuid4

from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    projects = op.create_table(
        "projects",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), nullable=False, index=True),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("pinned", sa.Boolean(), nullable=False),
        sa.Column("check_state", sa.String(16), nullable=False),
        sa.Column("check_token", sa.String(36), nullable=False),
        sa.Column("last_success_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "project_templates",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), nullable=False, index=True),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("protected_name", sa.String(160), nullable=False),
        sa.Column("keywords", sa.JSON(), nullable=False),
        sa.Column("is_default", sa.Boolean(), nullable=False),
        sa.UniqueConstraint("tenant_id", "name", name="uq_project_template_name"),
    )
    op.add_column("protected_brands", sa.Column("project_id", sa.String(36)))
    db = op.get_bind()
    brands = sa.Table("protected_brands", sa.MetaData(), autoload_with=db)
    for row in db.execute(sa.select(brands)).mappings().all():
        project_id = str(uuid4())
        db.execute(projects.insert().values(
            id=project_id, tenant_id=row["tenant_id"], name=row["name"],
            status="active" if row["monitoring_enabled"] else "paused",
            pinned=False, check_state="idle", check_token=str(uuid4()),
            created_at=row["created_at"], updated_at=row["created_at"],
        ))
        db.execute(brands.update().where(brands.c.id == row["id"]).values(project_id=project_id))
    if db.scalar(sa.select(sa.func.count()).select_from(brands).where(brands.c.project_id.is_(None))):
        raise RuntimeError("Not all brands were mapped to projects")
    with op.batch_alter_table("protected_brands") as batch:
        batch.alter_column("project_id", existing_type=sa.String(36), nullable=False)
        batch.create_foreign_key("fk_brand_project", "projects", ["project_id"], ["id"])
        batch.create_index("ix_protected_brands_project_id", ["project_id"])

    # A single source record may describe several names in several projects.
    with op.batch_alter_table("observations") as batch:
        batch.drop_constraint("uq_observation_dedupe", type_="unique")
        batch.create_unique_constraint(
            "uq_observation_dedupe", ["tenant_id", "brand_id", "domain", "source", "raw_hash"]
        )


def downgrade():
    raise RuntimeError("Restore a verified pre-project backup to retain the original installation.")
