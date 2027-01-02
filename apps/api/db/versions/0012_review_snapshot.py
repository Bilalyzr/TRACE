"""Keep review evidence and flag decisions with their original verification."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0012_review_snapshot"
down_revision = "0011_mention_input_url"


def upgrade() -> None:
    op.add_column("verification", sa.Column("review_snapshot", JSONB, nullable=True))


def downgrade() -> None:
    op.drop_column("verification", "review_snapshot")
