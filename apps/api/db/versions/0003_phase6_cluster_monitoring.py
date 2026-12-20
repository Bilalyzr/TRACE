"""Phase 6 schema additions for indicator clustering and risk-tiered monitoring.

Revision ID: 0003_phase6_cluster_monitoring
Revises: 0002_phase2_ingestion_registry
Create Date: 2026-12-20
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_phase6_cluster_monitoring"
down_revision: str | None = "0002_phase2_ingestion_registry"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "cluster",
        sa.Column("size", sa.Integer(), nullable=False, server_default="1"),
    )
    op.add_column(
        "cluster",
        sa.Column("summary", sa.Text(), nullable=False, server_default=""),
    )
    op.add_column(
        "cluster",
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )

    op.add_column(
        "indicator",
        sa.Column("cluster_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_indicator_cluster_id_cluster",
        "indicator",
        "cluster",
        ["cluster_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_indicator_cluster_id", "indicator", ["cluster_id"])

    op.add_column(
        "monitor_job",
        sa.Column("tier", sa.String(32), nullable=False, server_default="medium"),
    )
    op.add_column(
        "monitor_job",
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("monitor_job", "next_run_at")
    op.drop_column("monitor_job", "tier")
    op.drop_index("ix_indicator_cluster_id", table_name="indicator")
    op.drop_constraint("fk_indicator_cluster_id_cluster", "indicator", type_="foreignkey")
    op.drop_column("indicator", "cluster_id")
    op.drop_column("cluster", "updated_at")
    op.drop_column("cluster", "summary")
    op.drop_column("cluster", "size")
