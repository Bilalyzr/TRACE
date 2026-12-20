"""Phase 2 ingestion lineage, idempotency, registry counters, and whitelist_entry.

Revision ID: 0002_phase2_ingestion_registry
Revises: 0001_initial_schema
Create Date: 2026-12-20
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_phase2_ingestion_registry"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "ingest_batch",
        sa.Column("storage_uri", sa.String(1024), nullable=False, server_default=""),
    )
    op.add_column(
        "ingest_batch",
        sa.Column("mapping_profile", sa.String(64), nullable=False, server_default="ncrp_standard"),
    )
    op.add_column(
        "ingest_batch",
        sa.Column(
            "schema_confirmed", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
    )
    op.add_column(
        "ingest_batch",
        sa.Column("accepted_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "ingest_batch",
        sa.Column("rejected_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "ingest_batch",
        sa.Column("duplicate_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "ingest_batch",
        sa.Column(
            "rejection_report",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )

    op.add_column(
        "complaint",
        sa.Column("ncrp_id", sa.String(128), nullable=False, server_default=""),
    )
    op.add_column(
        "complaint",
        sa.Column("content_sha256", sa.String(64), nullable=False, server_default=""),
    )
    op.add_column(
        "complaint",
        sa.Column("file_sha256", sa.String(64), nullable=False, server_default=""),
    )
    op.add_column(
        "complaint",
        sa.Column("source_sheet", sa.String(128), nullable=False, server_default=""),
    )
    op.add_column(
        "complaint",
        sa.Column("source_row_number", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "complaint",
        sa.Column("language", sa.String(16), nullable=False, server_default="other"),
    )
    op.add_column("complaint", sa.Column("loss_amount", sa.Float(), nullable=True))
    op.create_index("ix_complaint_ncrp_id", "complaint", ["ncrp_id"])
    op.create_unique_constraint(
        "uq_complaint_ncrp_content_sha",
        "complaint",
        ["ncrp_id", "content_sha256"],
    )

    op.add_column(
        "indicator",
        sa.Column("complaint_count", sa.Integer(), nullable=False, server_default="1"),
    )
    op.add_column(
        "indicator",
        sa.Column("is_whitelisted", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )

    op.create_table(
        "whitelist_entry",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("domain", sa.String(253), nullable=False, unique=True),
        sa.Column("category", sa.String(64), nullable=False, server_default="curated"),
        sa.Column("source", sa.String(64), nullable=False, server_default="trusted_domains"),
        sa.Column("approved_by", sa.String(128), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_whitelist_entry_domain", "whitelist_entry", ["domain"])


def downgrade() -> None:
    op.drop_table("whitelist_entry")
    op.drop_column("indicator", "is_whitelisted")
    op.drop_column("indicator", "complaint_count")
    op.drop_constraint("uq_complaint_ncrp_content_sha", "complaint", type_="unique")
    op.drop_index("ix_complaint_ncrp_id", table_name="complaint")
    op.drop_column("complaint", "loss_amount")
    op.drop_column("complaint", "language")
    op.drop_column("complaint", "source_row_number")
    op.drop_column("complaint", "source_sheet")
    op.drop_column("complaint", "file_sha256")
    op.drop_column("complaint", "content_sha256")
    op.drop_column("complaint", "ncrp_id")
    op.drop_column("ingest_batch", "rejection_report")
    op.drop_column("ingest_batch", "duplicate_count")
    op.drop_column("ingest_batch", "rejected_count")
    op.drop_column("ingest_batch", "accepted_count")
    op.drop_column("ingest_batch", "schema_confirmed")
    op.drop_column("ingest_batch", "mapping_profile")
    op.drop_column("ingest_batch", "storage_uri")
