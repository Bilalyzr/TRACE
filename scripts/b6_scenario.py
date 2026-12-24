"""B6 acceptance slice for a fresh local cluster created by b6_local_lab."""

import asyncio
import os
import runpy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import nats
from alembic.migration import MigrationContext
from alembic.operations import Operations
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import func, select, table, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from temporalio.client import Client
from temporalio.worker import Worker
from trace_api.services.ingest_service import ingest_batch_file
from trace_worker_core.dispatch import dispatch_one, enqueue, schedule_due
from trace_worker_core.durable_activities import DurableActivities
from trace_worker_core.durable_bridge import DurableBridge
from trace_worker_core.nats_bridge import decode_collect_result
from trace_worker_core.workflows.workflows import IndicatorWorkflow
from trace_worker_enclave.nats_bridge import decode_collect_request, decode_enrich_request
from trace_worker_enclave.worker import process_collect_message

from trace_domain import EnrichResult
from trace_evidence import (
    EvidenceArtifactEntry,
    WORMStore,
    build_and_sign_manifest,
    sign_nats_envelope,
)


def migrate(conn):
    # Local PostgreSQL has no vector extension. This path never uses the embedding column.
    with Operations.context(MigrationContext.configure(conn)):
        from alembic import op

        execute = op.execute

        def local_sql(sql, *args, **kw):
            if "EXTENSION IF NOT EXISTS vector" in str(sql) or "USING hnsw" in str(sql):
                return
            return execute(sql, *args, **kw)

        from pgvector.sqlalchemy import Vector
        from sqlalchemy.ext.compiler import compiles

        @compiles(Vector, "postgresql")
        def vector_sql(*args, **kwargs):
            return "real[]"

        with patch.object(op, "execute", local_sql):
            for path in sorted(Path("apps/api/db/versions").glob("0*.py")):
                runpy.run_path(str(path))["upgrade"]()


async def run(url, nport, tport, *, migrated=False):
    engine = create_async_engine(url)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    if not migrated:
        async with engine.begin() as conn:
            await conn.run_sync(migrate)
    print("Migration OK", flush=True)
    store = WORMStore()
    csv = (
        Path("docs/demo_script.md")
        .read_text(encoding="utf8")
        .split("~~~csv\n")[1]
        .split("~~~")[0]
        .encode()
    )
    async with sessions() as session:
        for confirm in (False, True, True):
            report = await ingest_batch_file(
                session,
                raw_bytes=csv,
                filename="demo.csv",
                actor="lab",
                confirm_schema=confirm,
                forced_profile_id="ncrp_standard" if confirm else None,
            )
            print("Batch", report.accepted_count, report.duplicate_count, flush=True)
            if not confirm:
                assert not await session.scalar(text("SELECT count(*) FROM workflow_operation"))
        print(
            (
                await session.execute(text("select indicator_type,canonical_value from indicator"))
            ).all(),
            flush=True,
        )
        assert await session.scalar(text("SELECT count(*) FROM workflow_operation")) == 4
        assert await session.scalar(text("SELECT count(*) FROM indicator")) == 4
    client = await Client.connect(f"127.0.0.1:{tport}")

    async def connect(role, user):
        return await nats.connect(
            f"nats://127.0.0.1:{nport}", user=user, password=os.environ[f"NATS_{role}_PASSWORD"]
        )

    admin = await connect("ADMIN", "nats_admin")
    core = await connect("CORE", "core_worker")
    enclave = await connect("ENCLAVE", "enclave_worker")
    for kind in ("collect", "enrich"):
        for direction in ("request", "result"):
            await admin.jetstream().add_stream(
                name=f"{kind}_{direction}".upper(), subjects=[f"{kind}.{direction}"]
            )
    ckey = Ed25519PrivateKey.generate()
    ekey = Ed25519PrivateKey.generate()
    os.environ["TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX"] = ekey.public_key().public_bytes_raw().hex()

    def trusted(key):
        return {key.public_key().public_bytes_raw().hex()}

    changed = False
    corrupt = False
    silent = False

    async def respond(msg):
        kind = msg.subject.split(".")[0]
        if silent:
            await msg.ack()
            return
        if kind == "collect":
            req = decode_collect_request(msg.data, trusted_keys=trusted(ckey))
            assert set(req.model_dump()) == {"job_id", "url", "egress_profile", "nav_budget"}
            target = str(req.url)
            from scam_range.pages import CLUSTER_VPA, render_site_14_cluster

            variant = target[-1].upper()
            dom = (
                render_site_14_cluster(variant, "Synthetic", "Example offer")
                if "cluster-" in target
                else "<html>QR fixture</html>"
            )
            if changed:
                dom = dom.replace(CLUSTER_VPA, "changed@okaxis")
            dom = dom.encode()
            obj = store.write_bytes(dom, ext="html")
            art = EvidenceArtifactEntry(
                artifact_type="dom_html",
                filename="dom.html",
                storage_key=obj.storage_key,
                sha256=obj.sha256,
                size_bytes=len(dom),
            )
            manifest = build_and_sign_manifest(
                capture_id=uuid4(),
                job_id=req.job_id,
                target_url=target,
                final_url=target,
                artefacts=[art],
                private_key=ekey,
            )
            ref = store.write_bytes(manifest.model_dump_json().encode(), ext="json")
            manifest_entry = EvidenceArtifactEntry(
                artifact_type="manifest",
                filename="manifest.json",
                storage_key=ref.storage_key,
                sha256=ref.sha256,
                size_bytes=ref.size_bytes,
            )
            fixture = SimpleNamespace(
                artefacts=(art, manifest_entry),
                manifest=manifest,
                failure_code=None,
                http_status=200,
                final_url=target,
                page_flags={},
                guardrail_blocks=[],
                quarantine_findings=[],
            )
            with patch("trace_worker_enclave.worker.collect_url", AsyncMock(return_value=fixture)):
                signed = await process_collect_message(
                    msg.data, signing_key=ekey, trusted_keys=trusted(ckey)
                )
            result = decode_collect_result(signed, trusted_keys=trusted(ekey))
            assert result.manifest_sha256 == ref.sha256 and result.manifest_uri == ref.storage_key
            if corrupt:
                result = result.model_copy(update={"manifest_sha256": "0" * 64})
        else:
            req = decode_enrich_request(msg.data, trusted_keys=trusted(ckey))
            result = EnrichResult(
                job_id=req.job_id,
                domain=req.domain,
                success=True,
                observations=[
                    {
                        "source": "lab",
                        "observation_type": "dns",
                        "payload": {"records": {"A": ["192.0.2.7"]}},
                    }
                ],
            )
        subject = f"{kind}.result"
        wrong = sign_nats_envelope(
            subject=subject, model=result.model_copy(update={"job_id": uuid4()}), private_key=ekey
        )
        await enclave.jetstream().publish(subject, wrong.model_dump_json().encode())
        wrong = sign_nats_envelope(subject="wrong.result", model=result, private_key=ekey)
        await enclave.jetstream().publish(subject, wrong.model_dump_json().encode())
        altered = sign_nats_envelope(subject=subject, model=result, private_key=ekey)
        altered.payload["success"] = False
        await enclave.jetstream().publish(subject, altered.model_dump_json().encode())
        for signer in (ckey, ekey, ekey):
            raw = (
                sign_nats_envelope(subject=subject, model=result, private_key=signer)
                .model_dump_json()
                .encode()
            )
            await enclave.jetstream().publish(subject, raw)
        await msg.ack()

    for kind in ("collect", "enrich"):
        await enclave.jetstream().subscribe(
            f"{kind}.request",
            stream=f"{kind.upper()}_REQUEST",
            queue=f"enclave_{kind}",
            manual_ack=True,
            cb=respond,
        )

    async def worker():
        bridge = DurableBridge(sessions, core.jetstream(), ckey, trusted(ekey), store, timeout=5)
        await bridge.subscribe()
        acts = DurableActivities(sessions, bridge)
        return Worker(
            client,
            task_queue="trace-core-queue",
            workflows=[IndicatorWorkflow],
            activities=[
                acts.acquire_verified,
                acts.persist_verified,
                acts.finish_review,
                acts.mark_failed,
            ],
        )

    async def wait(state, total):
        for _ in range(90):
            async with sessions() as session:
                rows = (
                    await session.execute(
                        text("SELECT id,state,error_code FROM workflow_operation")
                    )
                ).all()
                if any(row.state == "failed" for row in rows):
                    raise RuntimeError(rows)
                if sum(row.state == state for row in rows) == total:
                    return
            await asyncio.sleep(0.5)
        raise RuntimeError(rows)

    # Simulate a lost Temporal start response before the outbox state commits.
    assert await dispatch_one(sessions, client)
    async with sessions.begin() as session:
        await session.execute(
            text("UPDATE workflow_operation SET state='queued' WHERE state='running'")
        )
    async with await worker():
        while await dispatch_one(sessions, client):
            pass
        await wait("review", 4)
        async with sessions.begin() as session:
            assert await session.scalar(text("SELECT count(*) FROM capture")) == 4
            assert (
                await session.scalar(
                    text("SELECT count(*) FROM enclave_job WHERE received_at IS NOT NULL")
                )
                == 8
            )
            assert await session.scalar(text("SELECT count(*) FROM bridge_rejection")) >= 40
        from trace_api.db.models import Assessment, Indicator
        from trace_api.routes.verification_notices import (
            VerificationSubmitRequest,
            _apply_verification,
        )

        from trace_domain import UserPrincipal

        async with sessions() as session:
            for oid in (await session.scalars(text("SELECT id FROM assessment"))).all():
                assessment = await session.get(Assessment, oid)
                await _apply_verification(
                    session,
                    assessment=assessment,
                    ind=await session.get(Indicator, assessment.indicator_id),
                    payload=VerificationSubmitRequest(assessment_id=oid, decision="confirmed"),
                    user=UserPrincipal(
                        user_id="lab", username="lab", roles=("supervisor",), auth_time=0
                    ),
                )
            assert await session.scalar(text("SELECT count(*) FROM verification")) == 4
    await core.drain()
    core = await connect("CORE", "core_worker")
    async with await worker():
        while await dispatch_one(sessions, client):
            pass
        await wait("completed", 4)
        changed = True
        async with sessions.begin() as session:
            await session.execute(
                text(
                    "UPDATE monitor_job SET next_run_at=now() "
                    "WHERE id=(SELECT m.id FROM monitor_job m JOIN indicator i "
                    "ON i.id=m.indicator_id WHERE i.canonical_value LIKE '%cluster-a')"
                )
            )
        await schedule_due(sessions)
        assert await dispatch_one(sessions, client)
        await wait("completed", 5)
        async with sessions() as session:
            for name in (
                "capture",
                "assessment",
                "enclave_job",
                "edge",
                "monitor_job",
                "alert",
                "bridge_rejection",
            ):
                print(name, await session.scalar(select(func.count()).select_from(table(name))))
            assert await session.scalar(text("SELECT count(*) FROM alert")) == 1
            diff = await session.scalar(text("SELECT details FROM alert LIMIT 1"))
            assert "payment" in diff["diff"], diff
            print("Scheduled payment change detected")
        corrupt = True
        async with sessions.begin() as session:
            iid = await session.scalar(text("SELECT id FROM indicator LIMIT 1"))
            failed = await enqueue(session, iid, "recollect")
        assert await dispatch_one(sessions, client)
        for _ in range(50):
            async with sessions() as session:
                state = await session.scalar(
                    text("SELECT state FROM workflow_operation WHERE id=:id"), dict(id=failed)
                )
                if state == "failed":
                    assert await session.scalar(text("SELECT count(*) FROM capture")) == 5
                    assert await session.scalar(text("SELECT count(*) FROM assessment")) == 4
                    print("Altered manifest blocked after activity retry")
                    break
            await asyncio.sleep(0.5)
        else:
            raise AssertionError("bad manifest did not fail")
        silent = True
        async with sessions.begin() as session:
            lost = await enqueue(session, iid, "recollect")
        assert await dispatch_one(sessions, client)
        for _ in range(45):
            await asyncio.sleep(0.5)
            async with sessions() as session:
                state = await session.scalar(
                    text("SELECT state FROM workflow_operation WHERE id=:id"), dict(id=lost)
                )
                if state == "failed":
                    assert (
                        await session.scalar(
                            text("SELECT count(*) FROM enclave_job WHERE operation_id=:oid"),
                            dict(oid=lost),
                        )
                        == 2
                    )
                    assert await session.scalar(text("SELECT count(*) FROM capture")) == 5
                    print("Timeout exhausted with two stable job IDs and no new capture")
                    break
        else:
            raise AssertionError("missing results did not fail")
    async with sessions() as session:
        from fastapi import Response
        from trace_api.auth import OPAClient
        from trace_api.routes.verification_notices import operation_status

        if migrated:
            for operation in await session.execute(text("SELECT id,state FROM workflow_operation")):
                status = await operation_status(
                    operation.id,
                    Response(),
                    UserPrincipal(
                        user_id="lab",
                        username="lab",
                        roles=("supervisor",),
                        unit="hq",
                        district="statewide",
                        auth_time=0,
                    ),
                    OPAClient(),
                    session,
                )
                assert status["terminal"] and status["state"] == operation.state
                events = status["events"]
                assert events[0]["status"] == "queued" and events[-1]["status"] == operation.state
                if operation.state == "failed":
                    assert status["error_code"] and any(e["attempt"] > 1 for e in events)
                elif status["assessment_id"]:
                    assert any(e["stage"] == "review" for e in events)
            from trace_api.db.models import Capture
            from trace_api.routes.evidence import capture_index

            captures = await session.scalars(select(Capture))
            for capture in captures:
                index = await capture_index(session, capture)
                assert index["capture_id"] == str(capture.id)
            print("Verified signed captures against persisted enclave receipts")
            print("Authorized status verified across restart, retry and failure")
    for nc in (core, enclave, admin):
        await nc.drain()
    await engine.dispose()
