"""Add investigations, investigation_indicators, investigation_notes, investigation_activities tables

Revision ID: 2026_11_12_0007
Revises: 2026_11_12_0006
Create Date: 2026-11-12 20:55:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '2026_11_12_0007'
down_revision: Union[str, None] = '2026_11_12_0006'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing = set(inspector.get_table_names())

    if 'investigations' not in existing:
        op.create_table(
            'investigations',
            sa.Column('id', sa.Integer(), primary_key=True, index=True),
            sa.Column('case_number', sa.String(length=50), unique=True, nullable=False, index=True),
            sa.Column('title', sa.String(length=255), nullable=False),
            sa.Column('description', sa.Text(), nullable=True),
            sa.Column('status', sa.String(length=50), nullable=False, server_default='Open', index=True),
            sa.Column('severity', sa.String(length=50), nullable=False, server_default='HIGH'),
            sa.Column('created_by_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True),
            sa.Column('assigned_to_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        )

    if 'investigation_indicators' not in existing:
        op.create_table(
            'investigation_indicators',
            sa.Column('id', sa.Integer(), primary_key=True, index=True),
            sa.Column('investigation_id', sa.Integer(), sa.ForeignKey('investigations.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('threat_id', sa.Integer(), sa.ForeignKey('threats.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('added_by_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint('investigation_id', 'threat_id', name='uq_investigation_threat'),
        )

    if 'investigation_notes' not in existing:
        op.create_table(
            'investigation_notes',
            sa.Column('id', sa.Integer(), primary_key=True, index=True),
            sa.Column('investigation_id', sa.Integer(), sa.ForeignKey('investigations.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('author_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
            sa.Column('content', sa.Text(), nullable=False),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        )

    if 'investigation_activities' not in existing:
        op.create_table(
            'investigation_activities',
            sa.Column('id', sa.Integer(), primary_key=True, index=True),
            sa.Column('investigation_id', sa.Integer(), sa.ForeignKey('investigations.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('actor_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
            sa.Column('action', sa.String(length=100), nullable=False, index=True),
            sa.Column('details', sa.Text(), nullable=False),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing = set(inspector.get_table_names())
    for tbl in ['investigation_activities', 'investigation_notes', 'investigation_indicators', 'investigations']:
        if tbl in existing:
            op.drop_table(tbl)

