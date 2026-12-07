"""Add watchlist_items table for user-specific IoC watchlists

Revision ID: 2026_11_12_0005
Revises: 2026_11_12_0004
Create Date: 2026-11-12 20:40:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '2026_11_12_0005'
down_revision: Union[str, None] = '2026_11_12_0004'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if 'watchlist_items' not in inspector.get_table_names():
        op.create_table(
            'watchlist_items',
            sa.Column('id', sa.Integer(), primary_key=True, index=True),
            sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('indicator', sa.String(length=255), nullable=False, index=True),
            sa.Column('indicator_type', sa.String(length=50), nullable=False, index=True),
            sa.Column('note', sa.Text(), nullable=True),
            sa.Column('threat_id', sa.Integer(), sa.ForeignKey('threats.id', ondelete='SET NULL'), nullable=True, index=True),
            sa.Column('last_known_severity', sa.String(length=50), nullable=True),
            sa.Column('last_known_status', sa.String(length=50), nullable=False, server_default='MONITORING'),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint('user_id', 'indicator', name='uq_watchlist_user_indicator'),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if 'watchlist_items' in inspector.get_table_names():
        op.drop_table('watchlist_items')

