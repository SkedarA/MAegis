"""Market selection and exact affiliate identities for each project."""
from alembic import op
import sqlalchemy as sa

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    for table in ("projects", "project_templates"):
        op.add_column(table, sa.Column("market", sa.String(6), nullable=False, server_default="GLOBAL"))
    op.add_column("projects", sa.Column("affiliates", sa.JSON, nullable=False, server_default="[]"))


def downgrade():
    op.drop_column("projects", "affiliates")
    for table in ("projects", "project_templates"):
        op.drop_column(table, "market")
