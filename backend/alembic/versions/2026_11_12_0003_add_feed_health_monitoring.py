"""Add feed health monitoring columns and feed_sync_logs table

Revision ID: 2026_11_12_0003
Revises: 2026_10_07_0002
Create Date: 2026-11-12 20:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '2026_11_12_0003'
down_revision: Union[str, None] = '2026_10_07_0002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = inspector.get_table_names()

    if 'threat_sources' in existing_tables:
        cols = {c['name'] for c in inspector.get_columns('threat_sources')}
        if 'last_api_status' not in cols:
            op.add_column('threat_sources', sa.Column('last_api_status', sa.Integer(), nullable=True))
        if 'last_duration_ms' not in cols:
            op.add_column('threat_sources', sa.Column('last_duration_ms', sa.Integer(), nullable=True))
        if 'failed_requests_count' not in cols:
            op.add_column('threat_sources', sa.Column('failed_requests_count', sa.Integer(), nullable=False, server_default='0'))
        if 'last_indicators_collected' not in cols:
            op.add_column('threat_sources', sa.Column('last_indicators_collected', sa.Integer(), nullable=False, server_default='0'))

    if 'feed_sync_logs' not in existing_tables:
        op.create_table(
            'feed_sync_logs',
            sa.Column('id', sa.Integer(), primary_key=True, index=True),
            sa.Column('source_id', sa.Integer(), sa.ForeignKey('threat_sources.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('status', sa.String(length=50), nullable=False, index=True),
            sa.Column('api_status_code', sa.Integer(), nullable=True),
            sa.Column('indicators_collected', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('created_count', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('updated_count', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('rejected_count', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('duration_ms', sa.Integer(), nullable=True),
            sa.Column('error_message', sa.Text(), nullable=True),
            sa.Column('triggered_by', sa.String(length=100), nullable=False, server_default='scheduler'),
            sa.Column('started_at', sa.DateTime(timezone=True), nullable=False, index=True),
            sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = inspector.get_table_names()

    if 'feed_sync_logs' in existing_tables:
        op.drop_table('feed_sync_logs')

    if 'threat_sources' in existing_tables:
        cols = {c['name'] for c in inspector.get_columns('threat_sources')}
        for col_name in ['last_indicators_collected', 'failed_requests_count', 'last_duration_ms', 'last_api_status']:
            if col_name in cols:
                op.drop_column('threat_sources', col_name)

