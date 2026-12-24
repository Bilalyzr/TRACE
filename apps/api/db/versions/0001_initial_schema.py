"""Initial 17-table TRACE schema, partitioning, pgvector/trgm indexes, and trace_audit_writer role.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-20
"""

from __future__ import annotations

import os
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from pgvector.sqlalchemy import Vector
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _pg_escape_literal(value: str) -> str:
    return value.replace("'", "''")


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")

    # 1. ingest_batch
    op.create_table(
        "ingest_batch",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("source_name", sa.String(128), nullable=False),
        sa.Column("unit", sa.String(64), nullable=False, server_default="hq"),
        sa.Column("district", sa.String(64), nullable=False, server_default="statewide"),
        sa.Column("file_sha256", sa.String(64), nullable=False),
        sa.Column("record_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("status", sa.String(32), nullable=False, server_default="ingested"),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )

    # 2. complaint
    op.create_table(
        "complaint",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "batch_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("ingest_batch.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("external_ref", sa.String(128), nullable=False, unique=True),
        sa.Column("unit", sa.String(64), nullable=False, server_default="hq"),
        sa.Column("district", sa.String(64), nullable=False, server_default="statewide"),
        sa.Column(
            "fraud_category", sa.String(64), nullable=False, server_default="other_cyber_fraud"
        ),
        sa.Column("narrative_redacted", sa.Text(), nullable=False, server_default=""),
        sa.Column("victim_pii_enc", sa.LargeBinary(), nullable=True),
        sa.Column(
            "reported_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_complaint_unit", "complaint", ["unit"])
    op.create_index("ix_complaint_district", "complaint", ["district"])

    # 3. indicator
    op.create_table(
        "indicator",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("indicator_type", sa.String(32), nullable=False),
        sa.Column("canonical_value", sa.String(2048), nullable=False),
        sa.Column("registry_status", sa.String(32), nullable=False, server_default="new"),
        sa.Column("blacklist_status", sa.String(32), nullable=False, server_default="unknown"),
        sa.Column("admiralty_grade", sa.String(4), nullable=False, server_default="F6"),
        sa.Column("unit", sa.String(64), nullable=False, server_default="hq"),
        sa.Column("district", sa.String(64), nullable=False, server_default="statewide"),
        sa.Column("embedding", Vector(1024), nullable=True),
        sa.Column(
            "first_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "indicator_type", "canonical_value", name="uq_indicator_type_canonical"
        ),
    )
    op.create_index("ix_indicator_indicator_type", "indicator", ["indicator_type"])
    op.create_index("ix_indicator_registry_status", "indicator", ["registry_status"])
    op.create_index("ix_indicator_unit", "indicator", ["unit"])
    op.create_index("ix_indicator_district", "indicator", ["district"])
    op.execute(
        "CREATE INDEX ix_indicator_canonical_trgm ON indicator "
        "USING gin (canonical_value gin_trgm_ops)"
    )
    op.execute(
        "CREATE INDEX ix_indicator_embedding_hnsw ON indicator "
        "USING hnsw (embedding vector_cosine_ops)"
    )

    # 4. mention
    op.create_table(
        "mention",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "complaint_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("complaint.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "indicator_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("indicator.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("mention_role", sa.String(32), nullable=False, server_default="unknown"),
        sa.Column("is_victim_pii", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("encrypted_value", sa.LargeBinary(), nullable=True),
        sa.Column("context_snippet", sa.Text(), nullable=False, server_default=""),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_mention_complaint_id", "mention", ["complaint_id"])
    op.create_index("ix_mention_indicator_id", "mention", ["indicator_id"])

    # 5. observation (monthly RANGE partitioned on observed_at)
    op.execute(
        """
        CREATE TABLE observation (
            id UUID NOT NULL,
            observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            indicator_id UUID NOT NULL REFERENCES indicator(id) ON DELETE CASCADE,
            source VARCHAR(64) NOT NULL,
            observation_type VARCHAR(64) NOT NULL,
            payload JSONB NOT NULL DEFAULT '{}'::jsonb,
            PRIMARY KEY (id, observed_at)
        ) PARTITION BY RANGE (observed_at)
        """
    )
    op.create_index("ix_observation_indicator_id", "observation", ["indicator_id"])
    for label, start, end in [
        ("2026_12", "2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z"),
        ("2027_01", "2027-01-01T00:00:00Z", "2027-02-01T00:00:00Z"),
        ("2027_02", "2027-02-01T00:00:00Z", "2027-03-01T00:00:00Z"),
        ("2027_03", "2027-03-01T00:00:00Z", "2027-04-01T00:00:00Z"),
    ]:
        op.execute(
            f"CREATE TABLE observation_{label} PARTITION OF observation "
            f"FOR VALUES FROM ('{start}') TO ('{end}')"
        )
    op.execute("CREATE TABLE observation_default PARTITION OF observation DEFAULT")

    # 6. capture
    op.create_table(
        "capture",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "indicator_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("indicator.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("job_id", postgresql.UUID(as_uuid=True), nullable=False, unique=True),
        sa.Column("target_url", sa.String(2048), nullable=False),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("failure_code", sa.String(48), nullable=True),
        sa.Column("final_url", sa.String(2048), nullable=True),
        sa.Column(
            "captured_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_capture_indicator_id", "capture", ["indicator_id"])

    # 7. artifact
    op.create_table(
        "artifact",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "capture_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("capture.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("artifact_type", sa.String(64), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("storage_uri", sa.String(1024), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("ed25519_sig_hex", sa.String(128), nullable=True),
        sa.Column("quarantine_status", sa.String(32), nullable=False, server_default="pending"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_artifact_capture_id", "artifact", ["capture_id"])
    op.create_index("ix_artifact_sha256", "artifact", ["sha256"])

    # 8. cluster
    op.create_table(
        "cluster",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("label", sa.String(256), nullable=False),
        sa.Column(
            "primary_category",
            sa.String(64),
            nullable=False,
            server_default="other_cyber_fraud",
        ),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("unit", sa.String(64), nullable=False, server_default="hq"),
        sa.Column("district", sa.String(64), nullable=False, server_default="statewide"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )

    # 9. edge
    op.create_table(
        "edge",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "src_indicator_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("indicator.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "dst_indicator_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("indicator.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "cluster_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("cluster.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("edge_type", sa.String(64), nullable=False),
        sa.Column("strength", sa.String(16), nullable=False, server_default="exact"),
        sa.Column("weight", sa.Float(), nullable=False, server_default="1.0"),
        sa.Column(
            "evidence_ref",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_edge_src_indicator_id", "edge", ["src_indicator_id"])
    op.create_index("ix_edge_dst_indicator_id", "edge", ["dst_indicator_id"])
    op.create_index("ix_edge_cluster_id", "edge", ["cluster_id"])

    # 10. assessment
    op.create_table(
        "assessment",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "indicator_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("indicator.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "cluster_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("cluster.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("fraud_category", sa.String(64), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("verification_status", sa.String(48), nullable=False, server_default="pending"),
        sa.Column("verified_by", sa.String(128), nullable=True),
        sa.Column(
            "whitelisted_conflict",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("unit", sa.String(64), nullable=False, server_default="hq"),
        sa.Column("district", sa.String(64), nullable=False, server_default="statewide"),
        sa.Column("model_version", sa.String(128), nullable=True),
        sa.Column("prompt_template_hash", sa.String(64), nullable=True),
        sa.Column("ruleset_version", sa.String(64), nullable=True),
        sa.Column(
            "rationale",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_assessment_indicator_id", "assessment", ["indicator_id"])
    op.create_index("ix_assessment_verification_status", "assessment", ["verification_status"])
    op.create_index("ix_assessment_unit", "assessment", ["unit"])
    op.create_index("ix_assessment_district", "assessment", ["district"])

    # 11. verification
    op.create_table(
        "verification",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "assessment_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("assessment.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("verifier_id", sa.String(128), nullable=False),
        sa.Column("decision", sa.String(48), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False, server_default=""),
        sa.Column(
            "verified_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_verification_assessment_id", "verification", ["assessment_id"])

    # 12. action
    op.create_table(
        "action",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "assessment_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("assessment.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("action_type", sa.String(64), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="draft"),
        sa.Column("approved_by", sa.String(128), nullable=True),
        sa.Column("unit", sa.String(64), nullable=False, server_default="hq"),
        sa.Column("district", sa.String(64), nullable=False, server_default="statewide"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_action_assessment_id", "action", ["assessment_id"])

    # 13. document
    op.create_table(
        "document",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "action_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("action.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("format", sa.String(16), nullable=False, server_default="docx"),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("storage_uri", sa.String(1024), nullable=False),
        sa.Column("generated_by", sa.String(128), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_document_action_id", "document", ["action_id"])

    # 14. monitor_job
    op.create_table(
        "monitor_job",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "indicator_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("indicator.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("cadence_cron", sa.String(64), nullable=False, server_default="0 */6 * * *"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_monitor_job_indicator_id", "monitor_job", ["indicator_id"])

    # 15. alert
    op.create_table(
        "alert",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "monitor_job_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("monitor_job.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "indicator_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("indicator.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("severity", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("title", sa.String(256), nullable=False),
        sa.Column(
            "details",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("acknowledged_by", sa.String(128), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_alert_indicator_id", "alert", ["indicator_id"])

    # 16. config_version
    op.create_table(
        "config_version",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("config_type", sa.String(64), nullable=False),
        sa.Column("version_tag", sa.String(64), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column(
            "payload",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("published_by", sa.String(128), nullable=False),
        sa.Column(
            "published_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_config_version_config_type", "config_version", ["config_type"])

    # 17. audit_event (monthly RANGE partitioned on ts, append-only)
    op.execute(
        """
        CREATE TABLE audit_event (
            id UUID NOT NULL,
            ts TIMESTAMPTZ NOT NULL DEFAULT now(),
            seq_no BIGINT GENERATED BY DEFAULT AS IDENTITY,
            actor VARCHAR(128) NOT NULL,
            action VARCHAR(128) NOT NULL,
            object_ref VARCHAR(256) NOT NULL,
            details JSONB NOT NULL DEFAULT '{}'::jsonb,
            prev_hash VARCHAR(64) NOT NULL,
            hash VARCHAR(64) NOT NULL,
            PRIMARY KEY (id, ts)
        ) PARTITION BY RANGE (ts)
        """
    )
    op.create_index("ix_audit_event_seq_no", "audit_event", ["seq_no"])
    op.create_index("ix_audit_event_actor", "audit_event", ["actor"])
    op.create_index("ix_audit_event_action", "audit_event", ["action"])
    op.create_index("ix_audit_event_object_ref", "audit_event", ["object_ref"])
    op.create_index("ix_audit_event_hash", "audit_event", ["hash"])

    audit_parts = [
        ("2026_12", "2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z"),
        ("2027_01", "2027-01-01T00:00:00Z", "2027-02-01T00:00:00Z"),
        ("2027_02", "2027-02-01T00:00:00Z", "2027-03-01T00:00:00Z"),
        ("2027_03", "2027-03-01T00:00:00Z", "2027-04-01T00:00:00Z"),
    ]
    for label, start, end in audit_parts:
        op.execute(
            f"CREATE TABLE audit_event_{label} PARTITION OF audit_event "
            f"FOR VALUES FROM ('{start}') TO ('{end}')"
        )
    op.execute("CREATE TABLE audit_event_default PARTITION OF audit_event DEFAULT")

    # Dedicated append-only audit writer role (AUD-2): INSERT and SELECT ONLY on audit_event
    writer_password = os.environ.get(
        "TRACE_AUDIT_WRITER_PASSWORD", "CHANGE_ME_AUDIT_WRITER_PASSWORD"
    )
    escaped_pw = _pg_escape_literal(writer_password)
    role_sql = f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trace_audit_writer') THEN
                CREATE ROLE trace_audit_writer LOGIN PASSWORD '{escaped_pw}'
                    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
            ELSE
                ALTER ROLE trace_audit_writer WITH PASSWORD '{escaped_pw}'
                    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
            END IF;
        END
        $$;
        """  # noqa: S608 # nosec B608
    op.execute(role_sql)
    op.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM trace_audit_writer")
    op.execute("GRANT USAGE ON SCHEMA public TO trace_audit_writer")
    op.execute("GRANT USAGE, SELECT ON SEQUENCE audit_event_seq_no_seq TO trace_audit_writer")
    op.execute("GRANT INSERT, SELECT ON TABLE audit_event TO trace_audit_writer")
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_event FROM trace_audit_writer")
    for label, _, _ in audit_parts:
        op.execute(
            f"REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_event_{label} FROM trace_audit_writer"
        )
    op.execute(
        "REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_event_default FROM trace_audit_writer"
    )


def downgrade() -> None:
    op.execute("REVOKE ALL ON TABLE audit_event FROM trace_audit_writer")
    op.execute("DROP TABLE IF EXISTS audit_event CASCADE")
    op.drop_table("config_version")
    op.drop_table("alert")
    op.drop_table("monitor_job")
    op.drop_table("document")
    op.drop_table("action")
    op.drop_table("verification")
    op.drop_table("assessment")
    op.drop_table("edge")
    op.drop_table("cluster")
    op.drop_table("artifact")
    op.drop_table("capture")
    op.execute("DROP TABLE IF EXISTS observation CASCADE")
    op.drop_table("mention")
    op.drop_table("indicator")
    op.drop_table("complaint")
    op.drop_table("ingest_batch")
