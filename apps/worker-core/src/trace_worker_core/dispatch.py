"""Transactional outbox. Only the dispatcher starts production workflows."""

from __future__ import annotations

import asyncio
import json
import logging
import tempfile
from collections.abc import Callable
from contextlib import suppress
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from temporalio.client import Client
from temporalio.common import WorkflowIDReusePolicy
from temporalio.exceptions import WorkflowAlreadyStartedError

from trace_worker_core.workflows.models import HumanVerificationSignal, IndicatorWorkflowInput

log = logging.getLogger(__name__)


async def enqueue(
    session: AsyncSession,
    iid: UUID,
    provenance: str,
    profile: str = "in-mobile",
    monitor_id: UUID | None = None,
) -> UUID:
    oid = uuid4()
    await session.execute(
        text("""INSERT INTO workflow_operation
        (id,logical_key,indicator_id,provenance,profile,monitor_id)
        VALUES (:id,:key,:iid,:source,:profile,:monitor)"""),
        dict(
            id=oid,
            key=f"{provenance}:{oid}",
            iid=iid,
            source=provenance,
            profile=profile,
            monitor=monitor_id,
        ),
    )
    return oid


async def queue_review(session: AsyncSession, assessment_id: UUID, payload: dict[str, Any]) -> None:
    await session.execute(
        text("""UPDATE workflow_operation SET decision=CAST(:decision AS jsonb),
        next_attempt=now(),attempts=0,state='signalling'
        WHERE assessment_id=:aid AND state='review' AND decision IS NULL"""),
        dict(aid=assessment_id, decision=json.dumps(payload)),
    )


async def dispatch_one(sessions: async_sessionmaker[AsyncSession], client: Client) -> bool:
    async with sessions.begin() as session:
        row = (
            (
                await session.execute(
                    text("""SELECT o.*,i.canonical_value,i.indicator_type,
            i.unit,i.district,i.is_whitelisted FROM workflow_operation o
            JOIN indicator i ON i.id=o.indicator_id
            WHERE o.state IN ('queued','signalling') AND o.next_attempt<=now()
            ORDER BY o.next_attempt,o.id LIMIT 1 FOR UPDATE OF o SKIP LOCKED""")
                )
            )
            .mappings()
            .first()
        )
        if not row:
            return False
        oid = row.id
        wid = f"indicator-{oid}"
        params = {"id": oid}
        try:
            async with asyncio.timeout(10):
                if row.state == "signalling":
                    await client.get_workflow_handle(wid).signal(
                        "human_verified", HumanVerificationSignal(**row.decision)
                    )
                    state = "finalizing"
                elif row.is_whitelisted:
                    state = "blocked"
                else:
                    from urllib.parse import urlsplit

                    url = row.canonical_value
                    if row.indicator_type == "domain":
                        url = "https://" + url
                    parsed_u = urlsplit(url)
                    if (
                        parsed_u.username
                        or parsed_u.password
                        or parsed_u.fragment
                        or parsed_u.query
                    ):
                        # COL-12 / P0.5: never send query/credentials/fragments to enclave.
                        # Log only host & reason code — never raw query parameters.
                        log.warning(
                            "Blocked enqueue %s (host=%s): forbidden_url_private_fields",
                            oid,
                            parsed_u.hostname or "<invalid>",
                        )
                        await session.execute(
                            text(
                                """UPDATE workflow_operation
                                SET state='blocked', error_code='rejected_url_private_fields'
                                WHERE id=:id"""
                            ),
                            params,
                        )
                        return True
                    inp = IndicatorWorkflowInput(
                        str(row.indicator_id),
                        url,
                        row.indicator_type,
                        row.provenance,
                        row.profile,
                        unit=row.unit,
                        district=row.district,
                        operation_id=str(oid),
                    )
                    with suppress(WorkflowAlreadyStartedError):
                        await client.start_workflow(
                            "IndicatorWorkflow",
                            inp,
                            id=wid,
                            task_queue="trace-core-queue",
                            id_reuse_policy=WorkflowIDReusePolicy.REJECT_DUPLICATE,
                            task_timeout=timedelta(seconds=10),
                        )
                    state = "running"
        except Exception as exc:
            log.warning("Dispatch %s: %s", oid, type(exc).__name__)
            await session.execute(
                text("""UPDATE workflow_operation SET attempts=attempts+1,
              next_attempt=now()+make_interval(secs=>least(300, power(2,attempts)::int)),
              state=CASE WHEN attempts>=7 THEN 'failed' ELSE state END,
              error_code='dispatch_failed' WHERE id=:id"""),
                params,
            )
        else:
            await session.execute(
                text("""UPDATE workflow_operation SET state=:state,
               delivered=(decision IS NOT NULL),error_code=NULL WHERE id=:id"""),
                dict(id=oid, state=state),
            )
    return True


async def schedule_due(
    sessions: async_sessionmaker[AsyncSession], *, as_of: datetime | None = None
) -> None:
    async with sessions.begin() as session:
        rows = (
            await session.execute(
                text("""SELECT m.id,m.indicator_id,m.tier FROM monitor_job m
           WHERE m.enabled AND m.next_run_at<=coalesce(:clock,now())
           AND NOT EXISTS (SELECT 1 FROM workflow_operation o WHERE o.monitor_id=m.id
           AND o.state IN ('queued','running')) ORDER BY next_run_at LIMIT 25
           FOR UPDATE OF m SKIP LOCKED"""),
                {"clock": as_of},
            )
        ).all()
        from trace_worker_core.monitoring.diff import TIER_SCHEDULE

        for mid, iid, tier in rows:
            _cron, seconds = TIER_SCHEDULE.get(str(tier), TIER_SCHEDULE["high"])
            await enqueue(session, iid, "monitor", monitor_id=mid)
            await session.execute(
                text("""UPDATE monitor_job
                SET next_run_at=coalesce(:clock,now())+make_interval(secs => :secs)
                WHERE id=:id"""),
                dict(id=mid, secs=float(seconds), clock=as_of),
            )


async def dispatch_loop(
    sessions: async_sessionmaker[AsyncSession], client: Client, connected: Callable[[], bool]
) -> None:
    while True:
        await schedule_due(sessions)
        if connected():
            (Path(tempfile.gettempdir()) / "trace-ready").touch()
        for _ in range(100):
            if not connected():
                break
            if not await dispatch_one(sessions, client):
                break
        await asyncio.sleep(1)
