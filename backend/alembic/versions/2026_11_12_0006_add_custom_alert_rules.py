"""Add alert_rules table and rule_id column on alerts

Revision ID: 2026_11_12_0006
Revises: 2026_11_12_0005
Create Date: 2026-11-12 20:45:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '2026_11_12_0006'
down_revision: Union[str, None] = '2026_11_12_0005'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = inspector.get_table_names()

    if 'alert_rules' not in existing_tables:
        op.create_table(
            'alert_rules',
            sa.Column('id', sa.Integer(), primary_key=True, index=True),
            sa.Column('user_id', sa.Integer(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('name', sa.String(length=255), nullable=False),
            sa.Column('description', sa.Text(), nullable=True),
            sa.Column('condition_type', sa.String(length=60), nullable=False, index=True),
            sa.Column('severity', sa.String(length=50), nullable=True),
            sa.Column('threat_type', sa.String(length=50), nullable=True),
            sa.Column('min_sources', sa.Integer(), nullable=False, server_default='2'),
            sa.Column('notification_preference', sa.String(length=50), nullable=False, server_default='IN_APP_AND_EMAIL'),
            sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.true(), index=True),
            sa.Column('last_triggered_at', sa.DateTime(timezone=True), nullable=True),
            sa.Column('trigger_count', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        )

    if 'alerts' in existing_tables:
        cols = {c['name'] for c in inspector.get_columns('alerts')}
        if 'rule_id' not in cols:
            op.add_column('alerts', sa.Column('rule_id', sa.Integer(), nullable=True))


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = inspector.get_table_names()

    if 'alerts' in existing_tables:
        cols = {c['name'] for c in inspector.get_columns('alerts')}
        if 'rule_id' in cols:
            op.drop_column('alerts', 'rule_id')

    if 'alert_rules' in existing_tables:
        op.drop_table('alert_rules')

