"""Add threat_events table for chronological threat investigation timeline

Revision ID: 2026_11_12_0004
Revises: 2026_11_12_0003
Create Date: 2026-11-12 20:30:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '2026_11_12_0004'
down_revision: Union[str, None] = '2026_11_12_0003'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if 'threat_events' not in inspector.get_table_names():
        op.create_table(
            'threat_events',
            sa.Column('id', sa.Integer(), primary_key=True, index=True),
            sa.Column('threat_id', sa.Integer(), sa.ForeignKey('threats.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('event_type', sa.String(length=60), nullable=False, index=True),
            sa.Column('title', sa.String(length=255), nullable=False),
            sa.Column('description', sa.Text(), nullable=False),
            sa.Column('source_name', sa.String(length=255), nullable=True),
            sa.Column('old_severity', sa.String(length=50), nullable=True),
            sa.Column('new_severity', sa.String(length=50), nullable=True),
            sa.Column('occurred_at', sa.DateTime(timezone=True), nullable=False, index=True),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if 'threat_events' in inspector.get_table_names():
        op.drop_table('threat_events')

