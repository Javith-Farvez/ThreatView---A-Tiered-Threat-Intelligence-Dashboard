"""Add status column to audit_logs table

Revision ID: 2026_11_12_0008
Revises: 2026_11_12_0007
Create Date: 2026-11-12 21:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '2026_11_12_0008'
down_revision: Union[str, None] = '2026_11_12_0007'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if 'audit_logs' in inspector.get_table_names():
        cols = {c['name'] for c in inspector.get_columns('audit_logs')}
        if 'status' not in cols:
            op.add_column(
                'audit_logs',
                sa.Column('status', sa.String(length=50), nullable=False, server_default='SUCCESS')
            )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if 'audit_logs' in inspector.get_table_names():
        cols = {c['name'] for c in inspector.get_columns('audit_logs')}
        if 'status' in cols:
            op.drop_column('audit_logs', 'status')

