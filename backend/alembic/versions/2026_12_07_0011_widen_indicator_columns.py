"""Widen indicator columns to String(2048) for full URL preservation in PostgreSQL

Revision ID: 2026_12_07_0011
Revises: 2026_12_07_0010
Create Date: 2026-12-07 23:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = '2026_12_07_0011'
down_revision: Union[str, None] = '2026_12_07_0010'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        op.alter_column(
            'threats',
            'indicator',
            existing_type=sa.String(length=255),
            type_=sa.String(length=2048),
            existing_nullable=False,
        )
        op.alter_column(
            'watchlist_items',
            'indicator',
            existing_type=sa.String(length=255),
            type_=sa.String(length=2048),
            existing_nullable=False,
        )
    else:
        with op.batch_alter_table('threats') as batch_op:
            batch_op.alter_column(
                'indicator',
                existing_type=sa.String(length=255),
                type_=sa.String(length=2048),
                existing_nullable=False,
            )
        with op.batch_alter_table('watchlist_items') as batch_op:
            batch_op.alter_column(
                'indicator',
                existing_type=sa.String(length=255),
                type_=sa.String(length=2048),
                existing_nullable=False,
            )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        op.alter_column(
            'watchlist_items',
            'indicator',
            existing_type=sa.String(length=2048),
            type_=sa.String(length=255),
            existing_nullable=False,
        )
        op.alter_column(
            'threats',
            'indicator',
            existing_type=sa.String(length=2048),
            type_=sa.String(length=255),
            existing_nullable=False,
        )

