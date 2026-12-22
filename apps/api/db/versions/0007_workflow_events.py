"""Record operation transitions and enclave receipts in the originating transaction."""

from alembic import op

revision = "0007_workflow_events"
down_revision = "0006_notice_snapshot"


def upgrade() -> None:
    op.execute("""CREATE TABLE workflow_event (
        seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        operation_id uuid NOT NULL REFERENCES workflow_operation(id) ON DELETE CASCADE,
        stage text NOT NULL, status text NOT NULL, attempt int NOT NULL DEFAULT 1,
        recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        error_code text
    )""")
    op.execute("CREATE INDEX workflow_history ON workflow_event(operation_id,seq)")
    op.execute("""CREATE FUNCTION record_workflow_transition() RETURNS trigger
        LANGUAGE plpgsql AS $$
    BEGIN
      IF TG_TABLE_NAME = 'workflow_operation' THEN
        INSERT INTO workflow_event(operation_id, stage, status, attempt, error_code)
        VALUES (NEW.id,
          CASE WHEN NEW.error_code='dispatch_failed' THEN
             CASE WHEN NEW.decision IS NULL THEN 'dispatch' ELSE 'signal' END
             WHEN NEW.state='failed' THEN coalesce(NEW.error_code,'workflow')
             ELSE NEW.state END,
          CASE WHEN NEW.error_code='dispatch_failed' AND NEW.state <> 'failed'
            THEN 'retry' ELSE NEW.state END,
          greatest(1,NEW.attempts), NEW.error_code);
      ELSE
        INSERT INTO workflow_event(operation_id,stage,status,error_code)
        VALUES (NEW.operation_id,split_part(NEW.subject,'.',1),
          CASE WHEN NEW.error_code IS NOT NULL THEN 'failed'
            WHEN NEW.received_at IS NOT NULL THEN 'received' ELSE 'requested' END,NEW.error_code);
      END IF;
      RETURN NEW;
    END $$""")
    op.execute("""CREATE TRIGGER operation_transition AFTER INSERT OR UPDATE OF state,attempts
        ON workflow_operation FOR EACH ROW EXECUTE FUNCTION record_workflow_transition()""")
    op.execute("""CREATE TRIGGER job_transition AFTER INSERT OR UPDATE OF received_at,error_code
        ON enclave_job FOR EACH ROW EXECUTE FUNCTION record_workflow_transition()""")


def downgrade() -> None:
    op.execute("DROP TRIGGER job_transition ON enclave_job")
    op.execute("DROP TRIGGER operation_transition ON workflow_operation")
    op.execute("DROP FUNCTION record_workflow_transition()")
    op.drop_table("workflow_event")
