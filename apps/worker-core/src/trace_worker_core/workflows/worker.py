"""Temporal Core Zone worker entrypoint (`trace-core-queue`)."""

from __future__ import annotations

import asyncio
import logging
import os

from temporalio.client import Client
from temporalio.worker import Worker

from trace_worker_core.workflows.activities import CoreWorkflowActivities
from trace_worker_core.workflows.workflows import (
    BatchIngestWorkflow,
    IndicatorWorkflow,
    MonitorPlannerWorkflow,
    NoticeWorkflow,
)

TASK_QUEUE = "trace-core-queue"
logger = logging.getLogger("trace.worker_core")


async def run_temporal_worker() -> None:
    addr = os.environ.get("TRACE_TEMPORAL_ADDR", "temporal:7233")
    client = await Client.connect(addr)
    acts = CoreWorkflowActivities()
    worker = Worker(
        client,
        task_queue=TASK_QUEUE,
        workflows=[
            BatchIngestWorkflow,
            IndicatorWorkflow,
            MonitorPlannerWorkflow,
            NoticeWorkflow,
        ],
        activities=[
            acts.resolve_registry,
            acts.collect_capture,
            acts.enrich_domain,
            acts.check_threat_intel,
            acts.navigate_agent,
            acts.analyze_payment_activity,
            acts.analyze_content_kit_activity,
            acts.update_graph_and_cluster,
            acts.classify_agent_activity,
            acts.score_rules_activity,
            acts.enqueue_review_activity,
            acts.recompute_verified_score_activity,
            acts.enroll_monitoring_activity,
            acts.run_due_monitoring_checks,
        ],
    )
    logger.info("worker-core Temporal worker listening on %s (%s)", addr, TASK_QUEUE)
    await worker.run()


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run_temporal_worker())


if __name__ == "__main__":
    main()
