"""baseline"""

from alembic import op
from alembic.autogenerate import compare_metadata
import sqlalchemy as sa


revision = '0001'
down_revision = None
branch_labels = None
depends_on = None


def baseline_schema():
    # Keep the original schema frozen when application models evolve.
    schema = sa.MetaData()

    sa.Table('analyst_accounts', schema,
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('email', sa.String(length=254), nullable=False),
        sa.Column('display_name', sa.String(length=160), nullable=False),
        sa.Column('role', sa.String(length=30), nullable=False),
        sa.Column('active', sa.Boolean(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'email', name='uq_analyst_tenant_email')
    )
    sa.Index(op.f('ix_analyst_accounts_tenant_id'), *(schema.tables["analyst_accounts"].c[name] for name in ['tenant_id']))
    sa.Table('audit_events', schema,
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('actor', sa.String(length=160), nullable=False),
        sa.Column('action', sa.String(length=100), nullable=False),
        sa.Column('resource_type', sa.String(length=60), nullable=False),
        sa.Column('resource_id', sa.String(length=36), nullable=False),
        sa.Column('payload', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    sa.Index(op.f('ix_audit_events_tenant_id'), *(schema.tables["audit_events"].c[name] for name in ['tenant_id']))
    sa.Table('background_jobs', schema,
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('job_type', sa.String(length=80), nullable=False),
        sa.Column('payload', sa.JSON(), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('attempts', sa.Integer(), nullable=False),
        sa.Column('run_after', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    sa.Index(op.f('ix_background_jobs_tenant_id'), *(schema.tables["background_jobs"].c[name] for name in ['tenant_id']))
    sa.Index('ix_jobs_claim', *(schema.tables["background_jobs"].c[name] for name in ['status', 'run_after', 'created_at']))
    sa.Table('organizations', schema,
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('name', sa.String(length=160), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    sa.Table('protected_brands', schema,
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('name', sa.String(length=160), nullable=False),
        sa.Column('canonical_name', sa.String(length=160), nullable=False),
        sa.Column('official_domains', sa.JSON(), nullable=False),
        sa.Column('trademarks', sa.JSON(), nullable=False),
        sa.Column('keywords', sa.JSON(), nullable=False),
        sa.Column('permitted_variations', sa.JSON(), nullable=False),
        sa.Column('monitoring_enabled', sa.Boolean(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    sa.Index('ix_brand_tenant_name', *(schema.tables["protected_brands"].c[name] for name in ['tenant_id', 'name']))
    sa.Index(op.f('ix_protected_brands_tenant_id'), *(schema.tables["protected_brands"].c[name] for name in ['tenant_id']))
    sa.Table('source_connectors', schema,
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('connector_type', sa.String(length=60), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('checkpoint', sa.JSON(), nullable=False),
        sa.Column('status', sa.String(length=30), nullable=False),
        sa.Column('last_success_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_error', sa.Text(), nullable=True),
        sa.Column('observations_seen', sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'connector_type', name='uq_connector_tenant_type')
    )
    sa.Index(op.f('ix_source_connectors_tenant_id'), *(schema.tables["source_connectors"].c[name] for name in ['tenant_id']))
    sa.Table('worker_heartbeats', schema,
        sa.Column('worker_name', sa.String(length=80), nullable=False),
        sa.Column('instance_id', sa.String(length=160), nullable=False),
        sa.Column('status', sa.String(length=30), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_cycle_started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_cycle_completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('cycle_count', sa.Integer(), nullable=False),
        sa.Column('last_error', sa.Text(), nullable=True),
        sa.Column('details', sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint('worker_name')
    )
    sa.Index(op.f('ix_worker_heartbeats_last_seen_at'), *(schema.tables["worker_heartbeats"].c[name] for name in ['last_seen_at']))
    sa.Table('candidates', schema,
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('brand_id', sa.String(length=36), nullable=False),
        sa.Column('domain', sa.String(length=253), nullable=False),
        sa.Column('unicode_domain', sa.String(length=253), nullable=False),
        sa.Column('source', sa.String(length=80), nullable=False),
        sa.Column('status', sa.String(length=30), nullable=False),
        sa.Column('first_seen_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['brand_id'], ['protected_brands.id'], ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'brand_id', 'domain', name='uq_candidate_brand_domain')
    )
    sa.Index(op.f('ix_candidates_domain'), *(schema.tables["candidates"].c[name] for name in ['domain']))
    sa.Index(op.f('ix_candidates_tenant_id'), *(schema.tables["candidates"].c[name] for name in ['tenant_id']))
    sa.Table('observations', schema,
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('brand_id', sa.String(length=36), nullable=True),
        sa.Column('source', sa.String(length=80), nullable=False),
        sa.Column('domain', sa.String(length=253), nullable=False),
        sa.Column('url', sa.Text(), nullable=True),
        sa.Column('raw_hash', sa.String(length=64), nullable=False),
        sa.Column('raw_payload', sa.JSON(), nullable=False),
        sa.Column('connector_version', sa.String(length=30), nullable=False),
        sa.Column('observed_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['brand_id'], ['protected_brands.id'], ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'source', 'raw_hash', name='uq_observation_dedupe')
    )
    sa.Index(op.f('ix_observations_domain'), *(schema.tables["observations"].c[name] for name in ['domain']))
    sa.Index(op.f('ix_observations_tenant_id'), *(schema.tables["observations"].c[name] for name in ['tenant_id']))
    sa.Table('incidents', schema,
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('brand_id', sa.String(length=36), nullable=False),
        sa.Column('candidate_id', sa.String(length=36), nullable=False),
        sa.Column('title', sa.String(length=260), nullable=False),
        sa.Column('domain', sa.String(length=253), nullable=False),
        sa.Column('status', sa.Enum('NEW', 'INVESTIGATING', 'LIKELY_ABUSE', 'CONFIRMED', 'FALSE_POSITIVE', 'MONITORING', 'CLOSED', name='incidentstatus'), nullable=False),
        sa.Column('severity', sa.Enum('INFORMATIONAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', name='severity'), nullable=False),
        sa.Column('risk_score', sa.Float(), nullable=False),
        sa.Column('confidence', sa.Float(), nullable=False),
        sa.Column('summary', sa.Text(), nullable=False),
        sa.Column('assigned_to', sa.String(length=160), nullable=True),
        sa.Column('decision_rationale', sa.Text(), nullable=True),
        sa.Column('detector_version', sa.String(length=30), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['brand_id'], ['protected_brands.id'], ),
        sa.ForeignKeyConstraint(['candidate_id'], ['candidates.id'], ),
        sa.PrimaryKeyConstraint('id')
    )
    sa.Index('ix_incident_queue', *(schema.tables["incidents"].c[name] for name in ['tenant_id', 'status', 'severity', 'created_at']))
    sa.Index(op.f('ix_incidents_domain'), *(schema.tables["incidents"].c[name] for name in ['domain']))
    sa.Index(op.f('ix_incidents_tenant_id'), *(schema.tables["incidents"].c[name] for name in ['tenant_id']))
    sa.Table('evidence_items', schema,
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('incident_id', sa.String(length=36), nullable=False),
        sa.Column('evidence_type', sa.String(length=60), nullable=False),
        sa.Column('source', sa.String(length=80), nullable=False),
        sa.Column('payload', sa.JSON(), nullable=False),
        sa.Column('raw_hash', sa.String(length=64), nullable=False),
        sa.Column('collected_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], ),
        sa.PrimaryKeyConstraint('id')
    )
    sa.Index(op.f('ix_evidence_items_tenant_id'), *(schema.tables["evidence_items"].c[name] for name in ['tenant_id']))
    sa.Table('incident_notes', schema,
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('incident_id', sa.String(length=36), nullable=False),
        sa.Column('author_id', sa.String(length=36), nullable=False),
        sa.Column('author_email', sa.String(length=254), nullable=False),
        sa.Column('author_name', sa.String(length=160), nullable=False),
        sa.Column('body', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], ),
        sa.PrimaryKeyConstraint('id')
    )
    sa.Index('ix_incident_note_timeline', *(schema.tables["incident_notes"].c[name] for name in ['tenant_id', 'incident_id', 'created_at']))
    sa.Index(op.f('ix_incident_notes_tenant_id'), *(schema.tables["incident_notes"].c[name] for name in ['tenant_id']))
    sa.Table('score_contributions', schema,
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('incident_id', sa.String(length=36), nullable=False),
        sa.Column('signal', sa.String(length=100), nullable=False),
        sa.Column('weight', sa.Float(), nullable=False),
        sa.Column('value', sa.Float(), nullable=False),
        sa.Column('explanation', sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], ),
        sa.PrimaryKeyConstraint('id')
    )
    return schema


def upgrade():
    schema = baseline_schema()
    connection = op.get_bind()
    tables = set(sa.inspect(connection).get_table_names()) - {"alembic_version"}
    if not tables:
        schema.create_all(connection)
    elif compare_metadata(op.get_context(), schema):
        raise RuntimeError("Existing MAegis schema differs from 0001. Back up and reconcile before migrating.")


def downgrade():
    raise RuntimeError("The baseline may contain pre-existing client data. Restore a verified backup instead.")
