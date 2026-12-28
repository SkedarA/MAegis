"""Persist initial discovery progress without re-enrolling existing projects."""
from alembic import op
import sqlalchemy as sa

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("projects", sa.Column("initial_scan", sa.JSON, nullable=True))


def downgrade():
    op.drop_column("projects", "initial_scan")
