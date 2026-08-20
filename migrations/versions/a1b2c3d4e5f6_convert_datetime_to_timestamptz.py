"""convert_datetime_to_timestamptz

Revision ID: a1b2c3d4e5f6
Revises: fefa04774e68
Create Date: 2026-08-10 18:35:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'a1b2c3d4e5f6'
down_revision: Union[str, Sequence[str], None] = 'fefa04774e68'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Convert all TIMESTAMP columns to TIMESTAMP WITH TIME ZONE (TIMESTAMPTZ)."""

    # assessment table
    op.alter_column('assessment', 'created_at',
                    type_=sa.DateTime(timezone=True),
                    existing_type=sa.DateTime(),
                    existing_nullable=False,
                    postgresql_using='created_at AT TIME ZONE \'UTC\'')
    op.alter_column('assessment', 'completed_at',
                    type_=sa.DateTime(timezone=True),
                    existing_type=sa.DateTime(),
                    existing_nullable=True,
                    postgresql_using='completed_at AT TIME ZONE \'UTC\'')

    # finding table
    op.alter_column('finding', 'collected_at',
                    type_=sa.DateTime(timezone=True),
                    existing_type=sa.DateTime(),
                    existing_nullable=False,
                    postgresql_using='collected_at AT TIME ZONE \'UTC\'')

    # rdapsnapshot table
    op.alter_column('rdapsnapshot', 'registration_date',
                    type_=sa.DateTime(timezone=True),
                    existing_type=sa.DateTime(),
                    existing_nullable=True,
                    postgresql_using='registration_date AT TIME ZONE \'UTC\'')
    op.alter_column('rdapsnapshot', 'expiration_date',
                    type_=sa.DateTime(timezone=True),
                    existing_type=sa.DateTime(),
                    existing_nullable=True,
                    postgresql_using='expiration_date AT TIME ZONE \'UTC\'')
    op.alter_column('rdapsnapshot', 'collected_at',
                    type_=sa.DateTime(timezone=True),
                    existing_type=sa.DateTime(),
                    existing_nullable=False,
                    postgresql_using='collected_at AT TIME ZONE \'UTC\'')

    # technologyobservation table
    op.alter_column('technologyobservation', 'collected_at',
                    type_=sa.DateTime(timezone=True),
                    existing_type=sa.DateTime(),
                    existing_nullable=False,
                    postgresql_using='collected_at AT TIME ZONE \'UTC\'')


def downgrade() -> None:
    """Revert TIMESTAMPTZ columns back to plain TIMESTAMP."""

    op.alter_column('technologyobservation', 'collected_at',
                    type_=sa.DateTime(),
                    existing_type=sa.DateTime(timezone=True),
                    existing_nullable=False)

    op.alter_column('rdapsnapshot', 'collected_at',
                    type_=sa.DateTime(),
                    existing_type=sa.DateTime(timezone=True),
                    existing_nullable=False)
    op.alter_column('rdapsnapshot', 'expiration_date',
                    type_=sa.DateTime(),
                    existing_type=sa.DateTime(timezone=True),
                    existing_nullable=True)
    op.alter_column('rdapsnapshot', 'registration_date',
                    type_=sa.DateTime(),
                    existing_type=sa.DateTime(timezone=True),
                    existing_nullable=True)

    op.alter_column('finding', 'collected_at',
                    type_=sa.DateTime(),
                    existing_type=sa.DateTime(timezone=True),
                    existing_nullable=False)

    op.alter_column('assessment', 'completed_at',
                    type_=sa.DateTime(),
                    existing_type=sa.DateTime(timezone=True),
                    existing_nullable=True)
    op.alter_column('assessment', 'created_at',
                    type_=sa.DateTime(),
                    existing_type=sa.DateTime(timezone=True),
                    existing_nullable=False)
