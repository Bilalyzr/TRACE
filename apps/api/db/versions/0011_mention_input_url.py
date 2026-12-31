"""Keep the submitted URL on its scoped complaint mention."""

import sqlalchemy as sa
from alembic import op

revision = "0011_mention_input_url"
down_revision = "0010_bind_capture_refs"


def upgrade() -> None:
    op.add_column("mention", sa.Column("input_url", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("mention", "input_url")
