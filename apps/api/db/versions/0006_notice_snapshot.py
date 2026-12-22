"""Bind decisions to the exact reviewed document set."""

from alembic import op

revision = "0006_notice_snapshot"
down_revision = "0005_durable_dispatch"


def upgrade() -> None:
    op.execute("""CREATE TABLE notice_snapshot (
        action_id uuid PRIMARY KEY, version uuid UNIQUE NOT NULL,
        assessment_id uuid NOT NULL, verification_id uuid NOT NULL,
        override_id bigint, documents jsonb NOT NULL
    )""")
    op.execute("""CREATE TRIGGER notice_snapshot_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON notice_snapshot FOR EACH STATEMENT EXECUTE FUNCTION reject_notice_change()""")


def downgrade() -> None:
    op.drop_table("notice_snapshot")
