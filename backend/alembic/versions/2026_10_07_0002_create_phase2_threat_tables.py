"""Update Phase 2 threat schema (threats, threat_sources, threat_source_mappings, alerts, brands)

Revision ID: 2026_10_07_0002
Revises: 2026_10_07_0001
Create Date: 2026-10-07 16:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '2026_10_07_0002'
down_revision: Union[str, None] = '2026_10_07_0001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())

    if 'threat_sources' in tables:
        cols = {c['name'] for c in inspector.get_columns('threat_sources')}
        if 'api_url' not in cols:
            op.add_column('threat_sources', sa.Column('api_url', sa.String(length=512), nullable=True))
        if 'enabled' not in cols:
            op.add_column('threat_sources', sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.true()))
        if 'last_sync_at' not in cols:
            op.add_column('threat_sources', sa.Column('last_sync_at', sa.DateTime(timezone=True), nullable=True))
        if 'last_success_at' not in cols:
            op.add_column('threat_sources', sa.Column('last_success_at', sa.DateTime(timezone=True), nullable=True))
        if 'last_error' not in cols:
            op.add_column('threat_sources', sa.Column('last_error', sa.Text(), nullable=True))

    if 'threats' in tables:
        cols = {c['name'] for c in inspector.get_columns('threats')}
        if 'indicator_type' not in cols:
            op.add_column('threats', sa.Column('indicator_type', sa.String(length=50), nullable=False, server_default='IP'))
        if 'risk_score' not in cols:
            op.add_column('threats', sa.Column('risk_score', sa.Integer(), nullable=False, server_default='50'))
        if 'confidence_score' not in cols:
            op.add_column('threats', sa.Column('confidence_score', sa.Integer(), nullable=False, server_default='70'))
        if 'country' not in cols:
            op.add_column('threats', sa.Column('country', sa.String(length=100), nullable=True))
        if 'country_code' not in cols:
            op.add_column('threats', sa.Column('country_code', sa.String(length=10), nullable=True))
        if 'industry' not in cols:
            op.add_column('threats', sa.Column('industry', sa.String(length=100), nullable=True))
        if 'description' not in cols:
            op.add_column('threats', sa.Column('description', sa.Text(), nullable=True))
        if 'first_seen' not in cols:
            op.add_column('threats', sa.Column('first_seen', sa.DateTime(timezone=True), nullable=True))
        if 'last_seen' not in cols:
            op.add_column('threats', sa.Column('last_seen', sa.DateTime(timezone=True), nullable=True))
        if 'is_active' not in cols:
            op.add_column('threats', sa.Column('is_active', sa.Boolean(), nullable=False, server_default=sa.true()))
        if 'updated_at' not in cols:
            op.add_column('threats', sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True))

        idx_names = {idx['name'] for idx in inspector.get_indexes('threats')}
        if 'ix_threats_indicator_unique' not in idx_names and 'ix_threats_indicator' not in idx_names:
            op.create_index('ix_threats_indicator_unique', 'threats', ['indicator'], unique=True)

    if 'threat_source_mappings' not in tables:
        op.create_table(
            'threat_source_mappings',
            sa.Column('id', sa.Integer(), primary_key=True, index=True),
            sa.Column('threat_id', sa.Integer(), sa.ForeignKey('threats.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('source_id', sa.Integer(), sa.ForeignKey('threat_sources.id', ondelete='CASCADE'), nullable=False, index=True),
            sa.Column('external_id', sa.String(length=255), nullable=True),
            sa.Column('raw_reference', sa.Text(), nullable=True),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        )

    if 'alerts' in tables:
        cols = {c['name'] for c in inspector.get_columns('alerts')}
        if 'alert_type' not in cols:
            op.add_column('alerts', sa.Column('alert_type', sa.String(length=100), nullable=False, server_default='CRITICAL_THREAT'))

    if 'brands' in tables:
        cols = {c['name'] for c in inspector.get_columns('brands')}
        if 'name' in cols and bind.dialect.name != 'sqlite':
            op.alter_column('brands', 'name', existing_type=sa.String(length=255), nullable=True)
        if 'brand_name' not in cols:
            op.add_column('brands', sa.Column('brand_name', sa.String(length=255), nullable=False, server_default=''))
        if 'enabled' not in cols:
            op.add_column('brands', sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.true()))


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())

    if 'threat_source_mappings' in tables:
        op.drop_table('threat_source_mappings')
