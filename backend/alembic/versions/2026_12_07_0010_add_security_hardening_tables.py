"""Add revoked_tokens, distributed_sync_locks, and scheduler_heartbeats tables

Revision ID: 2026_12_07_0010
Revises: 2026_12_06_0009
Create Date: 2026-12-07 00:15:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '2026_12_07_0010'
down_revision: Union[str, None] = '2026_12_06_0009'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())

    if 'revoked_tokens' not in tables:
        op.create_table(
            'revoked_tokens',
            sa.Column('id', sa.Integer(), primary_key=True),
            sa.Column('jti', sa.String(length=64), nullable=False),
            sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=True),
            sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
            sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index('ix_revoked_tokens_id', 'revoked_tokens', ['id'])
        op.create_index('ix_revoked_tokens_jti', 'revoked_tokens', ['jti'], unique=True)
        op.create_index('ix_revoked_tokens_user_id', 'revoked_tokens', ['user_id'])
        op.create_index('ix_revoked_tokens_expires_at', 'revoked_tokens', ['expires_at'])

    if 'distributed_sync_locks' not in tables:
        op.create_table(
            'distributed_sync_locks',
            sa.Column('lock_key', sa.String(length=100), primary_key=True),
            sa.Column('owner_id', sa.String(length=128), nullable=False),
            sa.Column('acquired_at', sa.DateTime(timezone=True), nullable=False),
            sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index('ix_distributed_sync_locks_expires_at', 'distributed_sync_locks', ['expires_at'])

    if 'scheduler_heartbeats' not in tables:
        op.create_table(
            'scheduler_heartbeats',
            sa.Column('worker_id', sa.String(length=128), primary_key=True),
            sa.Column('last_heartbeat_at', sa.DateTime(timezone=True), nullable=False),
            sa.Column('interval_minutes', sa.Integer(), nullable=False, server_default='60'),
            sa.Column('status', sa.String(length=50), nullable=False, server_default='running'),
        )
        op.create_index('ix_scheduler_heartbeats_last_heartbeat_at', 'scheduler_heartbeats', ['last_heartbeat_at'])


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())

    if 'scheduler_heartbeats' in tables:
        op.drop_table('scheduler_heartbeats')
    if 'distributed_sync_locks' in tables:
        op.drop_table('distributed_sync_locks')
    if 'revoked_tokens' in tables:
        op.drop_table('revoked_tokens')

