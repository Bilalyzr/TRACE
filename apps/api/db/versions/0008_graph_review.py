"""Version graph evidence and persist correlation reviews."""

from alembic import op

revision = "0008_graph_review"
down_revision = "0007_workflow_events"


def upgrade() -> None:
    op.execute("ALTER TABLE edge ADD COLUMN review_version uuid NOT NULL DEFAULT gen_random_uuid()")
    op.execute("""CREATE FUNCTION version_graph_edge() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF (NEW.src_indicator_id, NEW.dst_indicator_id, NEW.edge_type, NEW.strength,
          NEW.weight, NEW.evidence_ref) IS DISTINCT FROM
         (OLD.src_indicator_id, OLD.dst_indicator_id, OLD.edge_type, OLD.strength,
          OLD.weight, OLD.evidence_ref) THEN
        NEW.review_version := gen_random_uuid();
      ELSE
        NEW.review_version := OLD.review_version;
      END IF;
      RETURN NEW;
    END $$""")
    op.execute("""CREATE TRIGGER graph_edge_version BEFORE UPDATE ON edge
      FOR EACH ROW EXECUTE FUNCTION version_graph_edge()""")
    op.execute("""CREATE TABLE graph_review (
      version uuid PRIMARY KEY, edge_id uuid NOT NULL,
      unit text NOT NULL, district text NOT NULL, reviewer text NOT NULL,
      decision text NOT NULL CHECK (decision IN ('approved','rejected')),
      rationale text NOT NULL, evidence_ref jsonb NOT NULL,
      decided_at timestamptz NOT NULL DEFAULT now()
    )""")
    op.execute("""CREATE TRIGGER graph_review_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
      ON graph_review FOR EACH STATEMENT EXECUTE FUNCTION reject_notice_change()""")
    op.execute("""CREATE TABLE graph_suppression (
      unit text NOT NULL, district text NOT NULL,
      suppressed_cdn_ip_edges integer NOT NULL CHECK(suppressed_cdn_ip_edges >= 0),
      evaluated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(unit,district)
    )""")


def downgrade() -> None:
    op.drop_table("graph_suppression")
    op.drop_table("graph_review")
    op.execute("DROP TRIGGER graph_edge_version ON edge")
    op.execute("DROP FUNCTION version_graph_edge()")
    op.execute("ALTER TABLE edge DROP COLUMN review_version")
