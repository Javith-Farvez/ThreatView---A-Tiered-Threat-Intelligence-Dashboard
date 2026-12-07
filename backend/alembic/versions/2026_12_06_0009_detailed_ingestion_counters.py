"""Add detailed ingestion counters, quality status, and CVE indicator type

Revision ID: 2026_12_06_0009
Revises: 2026_11_12_0008
Create Date: 2026-12-06 18:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '2026_12_06_0009'
down_revision: Union[str, None] = '2026_11_12_0008'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())

    if bind.dialect.name == 'postgresql':
        op.execute(
            "DO $$ BEGIN "
            "IF EXISTS (SELECT 1 FROM pg_type WHERE typname = 'indicatortype') THEN "
            "ALTER TYPE indicatortype ADD VALUE IF NOT EXISTS 'CVE'; "
            "END IF; "
            "END $$;"
        )

    if 'threat_sources' in tables:
        cols = {c['name'] for c in inspector.get_columns('threat_sources')}
        ts_new = [
            ('last_quality_status', sa.Column('last_quality_status', sa.String(length=64), nullable=True)),
            ('last_fetched_count', sa.Column('last_fetched_count', sa.Integer(), nullable=False, server_default='0')),
            ('last_inserted_count', sa.Column('last_inserted_count', sa.Integer(), nullable=False, server_default='0')),
            ('last_updated_count', sa.Column('last_updated_count', sa.Integer(), nullable=False, server_default='0')),
            ('last_duplicate_count', sa.Column('last_duplicate_count', sa.Integer(), nullable=False, server_default='0')),
            ('last_rejected_count', sa.Column('last_rejected_count', sa.Integer(), nullable=False, server_default='0')),
            ('last_unsupported_count', sa.Column('last_unsupported_count', sa.Integer(), nullable=False, server_default='0')),
        ]
        for col_name, col_def in ts_new:
            if col_name not in cols:
                op.add_column('threat_sources', col_def)

    if 'feed_sync_logs' in tables:
        cols = {c['name'] for c in inspector.get_columns('feed_sync_logs')}
        fsl_new = [
            ('fetched_count', sa.Column('fetched_count', sa.Integer(), nullable=False, server_default='0')),
            ('duplicate_count', sa.Column('duplicate_count', sa.Integer(), nullable=False, server_default='0')),
            ('unsupported_count', sa.Column('unsupported_count', sa.Integer(), nullable=False, server_default='0')),
            ('quality_status', sa.Column('quality_status', sa.String(length=64), nullable=True)),
        ]
        for col_name, col_def in fsl_new:
            if col_name not in cols:
                op.add_column('feed_sync_logs', col_def)


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())

    if 'feed_sync_logs' in tables:
        cols = {c['name'] for c in inspector.get_columns('feed_sync_logs')}
        for col_name in ('quality_status', 'unsupported_count', 'duplicate_count', 'fetched_count'):
            if col_name in cols:
                op.drop_column('feed_sync_logs', col_name)

    if 'threat_sources' in tables:
        cols = {c['name'] for c in inspector.get_columns('threat_sources')}
        for col_name in (
            'last_unsupported_count',
            'last_rejected_count',
            'last_duplicate_count',
            'last_updated_count',
            'last_inserted_count',
            'last_fetched_count',
            'last_quality_status',
        ):
            if col_name in cols:
                op.drop_column('threat_sources', col_name)

