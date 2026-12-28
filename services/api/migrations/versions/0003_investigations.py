"""Group findings without changing their URLs, evidence or analyst decisions."""
from uuid import uuid4

from alembic import op
import sqlalchemy as sa

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

OPEN = sa.text("status NOT IN ('CLOSED','FALSE_POSITIVE')")


def upgrade():
    db = op.get_bind()
    duplicate = db.execute(sa.text("""
        SELECT tenant_id, brand_id, candidate_id FROM incidents
        WHERE status NOT IN ('CLOSED','FALSE_POSITIVE')
        GROUP BY tenant_id, brand_id, candidate_id HAVING count(*) > 1 LIMIT 1
    """)).first()
    if duplicate:
        raise RuntimeError(f"Review duplicate active findings for candidate {duplicate.candidate_id} "
                           "before upgrading. Preserve the history and close redundant findings.")

    op.add_column("incidents", sa.Column("calculated_severity", sa.String(20)))
    op.add_column("incidents", sa.Column("severity_override", sa.String(20)))
    # Infer the old machine label from the score. Preserve reviewed labels even when equal.
    db.execute(sa.text("""
        UPDATE incidents SET calculated_severity = CASE
            WHEN risk_score >= 85 THEN 'critical' WHEN risk_score >= 70 THEN 'high'
            WHEN risk_score >= 45 THEN 'medium' WHEN risk_score >= 20 THEN 'low'
            ELSE 'informational' END
    """))
    db.execute(sa.text("""
        UPDATE incidents SET severity_override = lower(CAST(severity AS VARCHAR))
        WHERE decision_rationale IS NOT NULL OR lower(CAST(severity AS VARCHAR)) <> calculated_severity
    """))
    with op.batch_alter_table("incidents") as batch:
        batch.alter_column("calculated_severity", existing_type=sa.String(20), nullable=False)
        batch.create_index("uq_open_candidate", ["tenant_id", "brand_id", "candidate_id"],
                           unique=True, postgresql_where=OPEN, sqlite_where=OPEN)

    timestamp = sa.DateTime(timezone=True)
    snapshots = op.create_table(
        "score_snapshots",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("incident_id", sa.String(36), sa.ForeignKey("incidents.id"), nullable=False, index=True),
        sa.Column("data", sa.JSON, nullable=False),
        sa.Column("created_at", timestamp, nullable=False),
    )
    cases = op.create_table(
        "investigations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("tenant_id", sa.String(36), nullable=False, index=True),
        sa.Column("project_id", sa.String(36), sa.ForeignKey("projects.id"), nullable=False, index=True),
        sa.Column("title", sa.String(260), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("assigned_to", sa.String(160)),
        sa.Column("severity_override", sa.String(20)),
        sa.Column("rationale", sa.Text),
        sa.Column("reviewed_at", timestamp),
        sa.Column("created_at", timestamp, nullable=False),
        sa.Column("updated_at", timestamp, nullable=False),
    )
    links = op.create_table(
        "investigation_findings",
        sa.Column("investigation_id", sa.String(36), sa.ForeignKey("investigations.id"), primary_key=True),
        sa.Column("incident_id", sa.String(36), sa.ForeignKey("incidents.id"), primary_key=True),
        sa.Column("active", sa.Boolean, nullable=False),
        sa.Column("linked_at", timestamp, nullable=False),
    )
    op.create_index("uq_open_investigation", "investigation_findings", ["incident_id"],
                    unique=True, postgresql_where=sa.text("active"), sqlite_where=sa.text("active"))

    rows = db.execute(sa.text("""
        SELECT i.*, b.project_id, c.unicode_domain FROM incidents i
        JOIN protected_brands b ON i.brand_id=b.id AND b.tenant_id=i.tenant_id
        JOIN candidates c ON i.candidate_id=c.id AND c.brand_id=b.id AND c.tenant_id=i.tenant_id
    """).columns(created_at=timestamp, updated_at=timestamp)).mappings()
    for item in rows:
        params = {"id": item["id"], "tenant": item["tenant_id"]}
        signals = db.execute(sa.text("""
            SELECT signal, weight, value, explanation FROM score_contributions WHERE incident_id=:id
        """), params).mappings()
        evidence = db.scalars(sa.text("""
            SELECT id FROM evidence_items WHERE incident_id=:id AND tenant_id=:tenant
        """), params).all()
        db.execute(snapshots.insert().values(
            id=str(uuid4()), incident_id=item["id"], created_at=item["updated_at"],
            data=dict(source="migration", score=item["risk_score"], confidence=item["confidence"],
                      severity=item["calculated_severity"], detector=item["detector_version"],
                      unicode_domain=item["unicode_domain"], summary=item["summary"],
                      contributions=[dict(s) for s in signals], evidence_ids=list(evidence)),
        ))
        if item["status"] == "NEW" and not item["decision_rationale"] and not item["assigned_to"]:
            continue
        active = item["status"] not in ("CLOSED", "FALSE_POSITIVE")
        case_id = str(uuid4())
        db.execute(cases.insert().values(
            id=case_id, tenant_id=item["tenant_id"], project_id=item["project_id"], title=item["title"],
            status="open" if active else "closed", assigned_to=item["assigned_to"],
            severity_override=item["severity_override"], rationale=item["decision_rationale"],
            created_at=item["created_at"], updated_at=item["updated_at"], reviewed_at=item["updated_at"],
        ))
        db.execute(links.insert().values(investigation_id=case_id, incident_id=item["id"],
                                         active=active, linked_at=item["created_at"]))


def downgrade():
    raise RuntimeError("Restore a verified pre-investigation backup to preserve historical decisions.")
