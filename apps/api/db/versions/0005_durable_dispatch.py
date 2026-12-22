"""Transactional dispatch, correlated enclave jobs and durable review delivery."""

from alembic import op

revision = "0005_durable_dispatch"
down_revision = "0004_notice_decisions"


def upgrade() -> None:
    op.execute("""CREATE TABLE workflow_operation (
      id uuid PRIMARY KEY, logical_key text UNIQUE NOT NULL,
      indicator_id uuid NOT NULL REFERENCES indicator(id),
      batch_id uuid REFERENCES ingest_batch(id), provenance text NOT NULL,
      profile text NOT NULL DEFAULT 'in-mobile',
      state text NOT NULL DEFAULT 'queued', attempts int NOT NULL DEFAULT 0,
      next_attempt timestamptz NOT NULL DEFAULT now(), error_code text,
      created_at timestamptz NOT NULL DEFAULT now(),
      assessment_id uuid UNIQUE REFERENCES assessment(id), capture_id uuid REFERENCES capture(id),
      decision jsonb, delivered boolean NOT NULL DEFAULT false,
      signals jsonb, snapshot jsonb, monitor_id uuid REFERENCES monitor_job(id)
    )""")
    op.execute("CREATE INDEX workflow_dispatch ON workflow_operation(state,next_attempt)")
    op.execute(
        "CREATE INDEX workflow_indicator ON workflow_operation(indicator_id,created_at DESC)"
    )
    op.execute("""CREATE TABLE enclave_job (
      job_id uuid PRIMARY KEY, operation_id uuid NOT NULL REFERENCES workflow_operation(id),
      subject text NOT NULL, request jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
      result jsonb, signer text, error_code text, received_at timestamptz,
      UNIQUE(operation_id,subject)
    )""")
    op.execute("""CREATE TABLE bridge_rejection (
      id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      rejected_at timestamptz NOT NULL DEFAULT now(), subject text NOT NULL,
      envelope_digest text NOT NULL, reason text NOT NULL
    )""")


def downgrade() -> None:
    op.drop_table("bridge_rejection")
    op.drop_table("enclave_job")
    op.drop_table("workflow_operation")
