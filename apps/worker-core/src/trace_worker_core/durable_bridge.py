"""Correlated signed JetStream jobs. The database commit precedes the broker ACK."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid5

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from temporalio import activity

from trace_domain import CollectRequest, CollectResult, EnrichRequest, EnrichResult
from trace_evidence import (
    CaptureManifest,
    SignedNatsEnvelope,
    WORMStore,
    sign_nats_envelope,
    verify_manifest_and_artefacts,
    verify_nats_envelope,
)
from trace_worker_core.workflows.models import (
    CaptureOutcome,
    EnrichmentOutcome,
    IndicatorWorkflowInput,
)

log = logging.getLogger(__name__)


def verify_capture(
    store: WORMStore, result: CollectResult, signer: str, *, require_dom: bool = True
) -> tuple[CaptureManifest, int]:
    if not result.manifest_uri or not result.manifest_sha256:
        raise ValueError("missing manifest")
    raw = store.read_verified(result.manifest_uri, result.manifest_sha256)
    manifest = CaptureManifest.model_validate_json(raw)
    if (
        manifest.public_key_hex != signer
        or manifest.job_id != result.job_id
        or manifest.target_url != str(result.url)
        or manifest.final_url != result.final_url
        or not manifest.artefacts
        or (require_dom and not any(a.artifact_type == "dom_html" for a in manifest.artefacts))
        or not verify_manifest_and_artefacts(manifest, store).valid
    ):
        raise ValueError("invalid capture")
    return manifest, len(raw)


class DurableBridge:
    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        js: Any,
        key: Ed25519PrivateKey,
        trusted: set[str],
        store: WORMStore,
        timeout: int = 65,
    ) -> None:
        if not trusted or not key or not js or not store:
            raise ValueError("Missing bridge dependency")
        self.sessions = sessions
        self.js = js
        self.key = key
        self.trusted = trusted
        self.store = store
        self.timeout = timeout

    async def subscribe(self) -> None:
        for kind in ("collect", "enrich"):
            await self.js.subscribe(
                f"{kind}.result",
                stream=f"{kind.upper()}_RESULT",
                queue=f"core_{kind}",
                manual_ack=True,
                cb=self.receive,
            )

    async def reject(self, session: AsyncSession, msg: Any, reason: str) -> None:
        await session.execute(
            text("""INSERT INTO bridge_rejection(subject,envelope_digest,reason)
         VALUES (:subject,:digest,:reason)"""),
            dict(subject=msg.subject, digest=hashlib.sha256(msg.data).hexdigest(), reason=reason),
        )

    async def receive(self, msg: Any) -> None:
        try:
            async with self.sessions.begin() as session:
                await self.accept(session, msg)
        except Exception:
            log.exception("Result transaction failed on %s", msg.subject)
            await msg.nak(delay=5)
            return
        await msg.ack()

    async def accept(self, session: AsyncSession, msg: Any) -> None:
        try:
            if msg.subject not in ("collect.result", "enrich.result"):
                raise ValueError("unknown subject")
            schema = CollectResult if msg.subject == "collect.result" else EnrichResult
            result = verify_nats_envelope(
                msg.data,
                expected_subject=msg.subject,
                schema_cls=schema,
                trusted_public_keys_hex=self.trusted,
            )
            if not isinstance(result, (CollectResult, EnrichResult)):
                raise ValueError("invalid schema")
            envelope = SignedNatsEnvelope.model_validate_json(msg.data)
            age = (datetime.now(UTC) - envelope.signed_at).total_seconds()
            if not -30 <= age <= 300:
                raise ValueError("stale result")
        except (ValueError, TypeError, KeyError):
            return await self.reject(session, msg, "invalid_envelope")
        job = (
            (
                await session.execute(
                    text("""SELECT j.*,o.state FROM enclave_job j
          JOIN workflow_operation o ON o.id=j.operation_id
          WHERE job_id=:id FOR UPDATE OF j"""),
                    dict(id=result.job_id),
                )
            )
            .mappings()
            .first()
        )
        if (
            not job
            or job.subject != msg.subject
            or (job.created_at - envelope.signed_at).total_seconds() > 30
        ):
            return await self.reject(session, msg, "unknown_or_mismatched_job")
        if job.received_at or job.error_code or job.state != "running":
            return await self.reject(session, msg, "duplicate_or_closed")
        target = "url" if isinstance(result, CollectResult) else "domain"
        if str(getattr(result, target)) != job.request[target]:
            return await self.reject(session, msg, "wrong_target")
        error = None
        store_result = True
        if isinstance(result, CollectResult) and result.failure_code is not None:
            # Expected target failure (F01..F99): persist CollectResult for Capture.
            if result.manifest_uri and result.manifest_sha256:
                try:
                    await asyncio.to_thread(
                        verify_capture,
                        self.store,
                        result,
                        envelope.public_key_hex,
                        require_dom=False,
                    )
                except (ValueError, OSError):
                    error = "invalid_manifest"
                    store_result = False
                    await self.reject(session, msg, error)
        elif not result.success or result.failure_code:
            error = str(result.failure_code or "enclave_failed")
            store_result = False
        elif isinstance(result, CollectResult):
            try:
                await asyncio.to_thread(verify_capture, self.store, result, envelope.public_key_hex)
            except (ValueError, OSError):
                error = "invalid_manifest"
                store_result = False
                await self.reject(session, msg, error)
        await session.execute(
            text("""UPDATE enclave_job SET result=CAST(:data AS jsonb),
          error_code=:error,signer=:signer,received_at=now() WHERE job_id=:id"""),
            dict(
                data=result.model_dump_json() if store_result else None,
                signer=envelope.public_key_hex,
                error=error,
                id=result.job_id,
            ),
        )

    async def collect(self, indicator_id: str, url: str, egress_profile: str) -> CaptureOutcome:
        oid = (activity.info().workflow_id or "").removeprefix("indicator-")
        inp = IndicatorWorkflowInput(
            indicator_id, url, operation_id=oid, egress_profile=egress_profile
        )
        job = await self.request(inp, "collect")
        result = CollectResult.model_validate(job.result)
        return CaptureOutcome(
            bool(result.success and result.failure_code is None),
            result.final_url or url,
            result.http_status,
            failure_code=str(result.failure_code) if result.failure_code else None,
            page_flags=result.page_flags,
        )

    async def enrich(self, indicator_id: str, domain: str) -> EnrichmentOutcome:
        oid = (activity.info().workflow_id or "").removeprefix("indicator-")
        inp = IndicatorWorkflowInput(indicator_id, "https://" + domain, operation_id=oid)
        job = await self.request(inp, "enrich")
        from trace_worker_core.durable_activities import enrichment

        return enrichment(EnrichResult.model_validate(job.result))[0]

    async def request(self, inp: IndicatorWorkflowInput, kind: str) -> Any:
        if not inp.operation_id:
            raise ValueError("Missing operation")
        oid = UUID(inp.operation_id)
        jid = uuid5(oid, kind)
        target = CollectRequest.model_validate(
            dict(job_id=jid, url=inp.url_or_value, egress_profile=inp.egress_profile)
        )
        req: CollectRequest | EnrichRequest
        if kind == "collect":
            req = target
        else:
            host = urlsplit(str(target.url)).hostname or ""
            req = EnrichRequest(job_id=jid, domain=host)
        async with self.sessions.begin() as session:
            await session.execute(
                text("""INSERT INTO enclave_job(job_id,operation_id,subject,request)
              SELECT :jid,id,:subject,CAST(:request AS jsonb) FROM workflow_operation
              WHERE id=:oid AND indicator_id=:iid AND state='running'
              ON CONFLICT (job_id) DO NOTHING"""),
                dict(
                    jid=jid,
                    oid=oid,
                    iid=UUID(inp.indicator_id),
                    subject=f"{kind}.result",
                    request=req.model_dump_json(),
                ),
            )
        async with asyncio.timeout(self.timeout):
            published = False
            while True:
                async with self.sessions() as session:
                    job = (
                        (
                            await session.execute(
                                text("""SELECT * FROM enclave_job WHERE job_id=:jid
                      AND operation_id=:oid"""),
                                dict(jid=jid, oid=oid),
                            )
                        )
                        .mappings()
                        .one()
                    )
                if job.request != req.model_dump(mode="json"):
                    raise ValueError("job target changed")
                if job.error_code:
                    raise ValueError(f"{jid}: {job.error_code}")
                if job.received_at:
                    return job
                if not published:
                    subject = f"{kind}.request"
                    env = sign_nats_envelope(subject=subject, model=req, private_key=self.key)
                    await self.js.publish(
                        subject, env.model_dump_json().encode(), headers={"Nats-Msg-Id": str(jid)}
                    )
                    published = True
                await asyncio.sleep(0.5)
