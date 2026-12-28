"""Bind assessments and verifications explicitly to capture_id (D-F03 / P0.3)."""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0010_bind_capture_refs"
down_revision: str | None = "0009_compliance_fields"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "assessment",
        sa.Column("capture_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_assessment_capture_id",
        "assessment",
        "capture",
        ["capture_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_assessment_capture_id", "assessment", ["capture_id"])

    op.add_column(
        "verification",
        sa.Column("capture_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_verification_capture_id",
        "verification",
        "capture",
        ["capture_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_verification_capture_id", "verification", ["capture_id"])

    # Backfill assessment.capture_id safely where rationale->>'capture_id' is a valid capture UUID.
    op.execute(
        sa.text(
            """
            UPDATE assessment a
            SET capture_id = c.id
            FROM capture c
            WHERE a.capture_id IS NULL
              AND (a.rationale->>'capture_id') ~*
                  '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
              AND c.id = CAST(a.rationale->>'capture_id' AS uuid)
              AND c.indicator_id = a.indicator_id
            """
        )
    )
    # Backfill verification.capture_id from its owning assessment.
    op.execute(
        sa.text(
            """
            UPDATE verification v
            SET capture_id = a.capture_id
            FROM assessment a
            WHERE v.capture_id IS NULL
              AND v.assessment_id = a.id
              AND a.capture_id IS NOT NULL
            """
        )
    )


def downgrade() -> None:
    op.drop_index("ix_verification_capture_id", table_name="verification")
    op.drop_constraint("fk_verification_capture_id", "verification", type_="foreignkey")
    op.drop_column("verification", "capture_id")
    op.drop_index("ix_assessment_capture_id", table_name="assessment")
    op.drop_constraint("fk_assessment_capture_id", "assessment", type_="foreignkey")
    op.drop_column("assessment", "capture_id")
