"""Append-only supervisor and final notice decisions."""

from alembic import op

revision = "0004_notice_decisions"
down_revision = "0003_phase6_cluster_monitoring"


def upgrade() -> None:
    op.execute("""CREATE TABLE notice_decision (
      version bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      assessment_id uuid NOT NULL, action_id uuid UNIQUE,
      verification_id uuid NOT NULL, verifier text NOT NULL,
      approver text NOT NULL CHECK (approver <> verifier),
      reason text NOT NULL, decided_at timestamptz DEFAULT now() NOT NULL
    )""")
    op.execute("""CREATE FUNCTION reject_notice_change() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'Immutable notice decision'; END $$""")
    op.execute("""CREATE TRIGGER notice_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
      ON notice_decision FOR EACH STATEMENT EXECUTE FUNCTION reject_notice_change()""")


def downgrade() -> None:
    op.execute("DROP TABLE notice_decision")
    op.execute("DROP FUNCTION reject_notice_change()")
