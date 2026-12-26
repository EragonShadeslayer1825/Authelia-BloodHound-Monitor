"""Baseline schema. Tables that already exist are left as they are."""
import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None


def upgrade() -> None:
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    if "alerts" not in existing:
        op.create_table('alerts',
        sa.Column('finding_id', sa.Integer(), autoincrement=False, nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('attempts', sa.Integer(), nullable=False),
        sa.Column('sent_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('error', sa.String(), nullable=False),
        sa.PrimaryKeyConstraint('finding_id')
        )
        op.create_index(op.f('ix_alerts_status'), 'alerts', ['status'], unique=False)
    if "findings" not in existing:
        op.create_table('findings',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('query_id', sa.String(length=100), nullable=False),
        sa.Column('query_name', sa.String(length=200), nullable=False),
        sa.Column('severity', sa.String(length=20), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('dedupe_key', sa.String(length=64), nullable=False),
        sa.Column('summary', sa.String(), nullable=False),
        sa.Column('row', sa.JSON(), nullable=False),
        sa.Column('remediation', sa.String(), nullable=False),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('occurrence_count', sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('query_id', 'dedupe_key')
        )
        op.create_index(op.f('ix_findings_query_id'), 'findings', ['query_id'], unique=False)
        op.create_index(op.f('ix_findings_severity'), 'findings', ['severity'], unique=False)
        op.create_index(op.f('ix_findings_status'), 'findings', ['status'], unique=False)
    if "job_runs" not in existing:
        op.create_table('job_runs',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('job', sa.String(length=20), nullable=False),
        sa.Column('ran_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('ok', sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint('id')
        )
        op.create_index(op.f('ix_job_runs_job'), 'job_runs', ['job'], unique=False)
    if "queries" not in existing:
        op.create_table('queries',
        sa.Column('id', sa.String(length=100), nullable=False),
        sa.Column('name', sa.String(length=200), nullable=False),
        sa.Column('description', sa.String(), nullable=False),
        sa.Column('cypher', sa.String(), nullable=False),
        sa.Column('severity', sa.String(length=20), nullable=False),
        sa.Column('remediation', sa.String(), nullable=False),
        sa.Column('owner', sa.String(), nullable=False),
        sa.Column('tags', sa.JSON(), nullable=False),
        sa.Column('result_limit', sa.Integer(), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('alerting', sa.Boolean(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
        )
    if "query_runs" not in existing:
        op.create_table('query_runs',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('query_id', sa.String(length=100), nullable=False),
        sa.Column('ran_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('ok', sa.Boolean(), nullable=False),
        sa.Column('rows', sa.Integer(), nullable=False),
        sa.Column('error', sa.String(), nullable=False),
        sa.PrimaryKeyConstraint('id')
        )
        op.create_index(op.f('ix_query_runs_query_id'), 'query_runs', ['query_id'], unique=False)
    if "settings" not in existing:
        op.create_table('settings',
        sa.Column('key', sa.String(length=50), nullable=False),
        sa.Column('value', sa.String(length=200), nullable=False),
        sa.PrimaryKeyConstraint('key')
        )


def downgrade() -> None:
    for table in ['settings', 'query_runs', 'queries', 'job_runs', 'findings', 'alerts']:
        op.drop_table(table)
