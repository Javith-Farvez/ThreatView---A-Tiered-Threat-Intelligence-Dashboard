"""Update Phase 2 threat schema (threats, threat_sources, threat_source_mappings)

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
    pass


def downgrade() -> None:
    pass
