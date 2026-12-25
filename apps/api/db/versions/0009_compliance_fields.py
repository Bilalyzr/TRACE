"""Add suspect_details on complaint and failure/capture metadata on capture."""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009_compliance_fields"
down_revision: str | None = "0008_graph_review"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "complaint",
        sa.Column("suspect_details", sa.Text(), nullable=False, server_default=""),
    )
    op.add_column(
        "capture",
        sa.Column("failure_detail", sa.String(64), nullable=True),
    )
    op.add_column(
        "capture",
        sa.Column("title", sa.String(512), nullable=True),
    )
    op.add_column(
        "capture",
        sa.Column(
            "redirect_chain",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.add_column(
        "capture",
        sa.Column(
            "page_flags",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )


def downgrade() -> None:
    op.drop_column("capture", "page_flags")
    op.drop_column("capture", "redirect_chain")
    op.drop_column("capture", "title")
    op.drop_column("capture", "failure_detail")
    op.drop_column("complaint", "suspect_details")
