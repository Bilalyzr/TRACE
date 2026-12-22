"""Durable production activities. No evidence bodies travel through Temporal."""

from __future__ import annotations

import asyncio
import base64
import json
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit
from uuid import UUID, uuid5

from sqlalchemy import delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from temporalio import activity
from trace_api.db.models import (
    Alert,
    Artifact,
    Assessment,
    Capture,
    Cluster,
    Edge,
    Indicator,
    MonitorJob,
    Observation,
)

from trace_domain import CollectResult, EnrichResult
from trace_evidence import CaptureManifest, WORMStore
from trace_graph import (
    IndicatorSignalBundle,
    compute_incremental_clusters,
    extract_infrastructure_edges,
)
from trace_worker_core.durable_bridge import DurableBridge, verify_capture
from trace_worker_core.monitoring import tier_schedule_for_level
from trace_worker_core.workflows.activities import CoreWorkflowActivities
from trace_worker_core.workflows.models import (
    CaptureOutcome,
    EnrichmentOutcome,
    HumanVerificationSignal,
    IndicatorWorkflowInput,
    RegistryResolution,
    ThreatIntelOutcome,
)


def hydrate(store: WORMStore, manifest: CaptureManifest, result: CollectResult) -> CaptureOutcome:
    cap = CaptureOutcome(
        True,
        manifest.final_url,
        result.http_status,
        page_flags=result.page_flags,
        evidence_ids=[str(manifest.capture_id)],
    )
    for entry in manifest.artefacts:
        kind = entry.artifact_type
        if kind not in ("dom_html", "visible_text", "favicon", "har") and not kind.startswith(
            ("screenshot", "js_")
        ):
            continue
        data = store.read_verified(entry.storage_key, entry.sha256)
        if kind in ("dom_html", "visible_text"):
            setattr(cap, kind, data.decode("utf8"))
        elif kind == "har":
            cap.har_entries = json.loads(data)["log"]["entries"]
        elif kind == "favicon":
            cap.favicon_b64 = base64.b64encode(data).decode()
        elif kind.startswith("js_"):
            cap.js_blobs_b64.append(base64.b64encode(data).decode())
        else:
            cap.images_b64.append(base64.b64encode(data).decode())
    return cap


def enrichment(result: EnrichResult) -> tuple[EnrichmentOutcome, ThreatIntelOutcome]:
    obs = {o["observation_type"]: o["payload"] for o in result.observations}
    dns = obs.get("dns", {})
    records = dns.get("records", {})
    rdap = obs.get("rdap", {})
    enr = EnrichmentOutcome(
        result.domain,
        ips=records.get("A", []),
        nameservers=records.get("NS", []),
        cdn_providers=[dns["cdn_waf"]] if dns.get("cdn_waf") else [],
        cert_sans=obs.get("tls", {}).get("ct_names", []),
        created_at=rdap.get("created") or None,
        whois_privacy_or_unavailable=not rdap.get("created"),
        lookalike_checked=False,
        dns_checked="dns" in obs,
        rdap_checked="rdap" in obs,
        tls_checked="tls" in obs,
    )
    hits = [
        o["source"]
        for o in result.observations
        if o["observation_type"] == "threat_intel" and o["payload"].get("matched")
    ]
    return enr, ThreatIntelOutcome(checked="threat_intel" in obs, matched=bool(hits), sources=hits)


async def previous_signals(session: AsyncSession, ind: Indicator) -> list[IndicatorSignalBundle]:
    rows = await session.execute(
        text("""SELECT DISTINCT ON (o.indicator_id) o.signals
        FROM workflow_operation o JOIN indicator i ON i.id=o.indicator_id
        WHERE i.unit=:unit AND i.district=:district AND i.id<>:id AND o.signals IS NOT NULL
        ORDER BY o.indicator_id,o.created_at DESC"""),
        dict(unit=ind.unit, district=ind.district, id=ind.id),
    )
    return [IndicatorSignalBundle.model_validate(v) for v in rows.scalars()]


async def persist_graph(
    session: AsyncSession, ind: Indicator, signals: IndicatorSignalBundle
) -> UUID:
    # Serialize graph changes within a scope, including concurrent initial captures.
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:scope,0))"),
        dict(scope=f"{ind.unit}/{ind.district}"),
    )
    bundles = sorted([signals, *await previous_signals(session, ind)], key=lambda b: b.indicator_id)
    report = extract_infrastructure_edges(bundles)
    await session.execute(
        text("""INSERT INTO graph_suppression(unit,district,suppressed_cdn_ip_edges)
        VALUES (:unit,:district,:count)
        ON CONFLICT(unit,district) DO UPDATE SET
        suppressed_cdn_ip_edges=excluded.suppressed_cdn_ip_edges,evaluated_at=now()"""),
        {"unit": ind.unit, "district": ind.district, "count": report.suppressed_cdn_ip_edges},
    )
    graph = compute_incremental_clusters(bundles, list(report.edges))
    # Retire generated edges absent from current evidence, including newly suppressed shared IPs.
    bundle_ids = [UUID(b.indicator_id) for b in bundles]
    persisted = (
        await session.scalars(
            select(Edge).where(
                Edge.src_indicator_id.in_(bundle_ids), Edge.dst_indicator_id.in_(bundle_ids)
            )
        )
    ).all()
    current_ids = set()
    for candidate in report.edges:
        src, dst = sorted((candidate.src_indicator_id, candidate.dst_indicator_id))
        current_ids.add(uuid5(UUID(src), f"{dst}:{candidate.edge_type}"))
    stale = []
    for row in persisted:
        src, dst = sorted((str(row.src_indicator_id), str(row.dst_indicator_id)))
        generated = uuid5(UUID(src), f"{dst}:{row.edge_type}")
        if row.id == generated and row.id not in current_ids:
            stale.append(row.id)
    if stale:
        await session.execute(delete(Edge).where(Edge.id.in_(stale)))
    for group in graph.clusters:
        cid = UUID(group.cluster_id)
        await session.merge(
            Cluster(
                id=cid,
                label=group.label,
                size=group.size,
                unit=ind.unit,
                district=ind.district,
                primary_category=group.primary_category,
            )
        )
        await session.flush()
        await session.execute(
            update(Indicator)
            .where(Indicator.id.in_([UUID(x) for x in group.member_ids]))
            .values(cluster_id=cid)
        )
    for edge in report.edges:
        src, dst = sorted([edge.src_indicator_id, edge.dst_indicator_id])
        await session.merge(
            Edge(
                id=uuid5(UUID(src), f"{dst}:{edge.edge_type}"),
                src_indicator_id=UUID(src),
                dst_indicator_id=UUID(dst),
                edge_type=edge.edge_type.value,
                strength=edge.strength.value,
                weight=edge.weight,
                evidence_ref=edge.evidence,
                cluster_id=UUID(graph.indicator_cluster_map[src]),
            )
        )
    return UUID(graph.indicator_cluster_map[str(ind.id)])


class DurableActivities:
    def __init__(self, sessions: async_sessionmaker[AsyncSession], bridge: DurableBridge) -> None:
        self.sessions = sessions
        self.bridge = bridge

    async def _attempt(self, operation_id: str) -> None:
        info = activity.info()
        if info.workflow_id != f"indicator-{operation_id}":
            raise ValueError("Invalid operation")
        # Persist separately so failed activity transactions cannot erase retry history.
        async with self.sessions.begin() as session:
            await session.execute(
                text("""INSERT INTO workflow_event
                (operation_id,stage,status,attempt) VALUES (:id,:stage,:status,:attempt)"""),
                {
                    "id": UUID(operation_id),
                    "stage": info.activity_type,
                    "attempt": info.attempt,
                    "status": "retry" if info.attempt > 1 else "started",
                },
            )

    @activity.defn
    async def acquire_verified(self, inp: IndicatorWorkflowInput) -> None:
        async with self.sessions() as session:
            # A Temporal start can be polled before the dispatcher commits.
            state = await session.scalar(
                text("""SELECT state FROM workflow_operation
                WHERE id=:id AND indicator_id=:iid FOR UPDATE"""),
                dict(id=UUID(inp.operation_id), iid=UUID(inp.indicator_id)),
            )
            if state != "running":
                raise ValueError("inactive operation")
            ind = await session.get(Indicator, UUID(inp.indicator_id))
            if not ind or ind.is_whitelisted or ind.indicator_type not in ("url", "domain"):
                raise ValueError("blocked indicator")
            expected = ("https://" if ind.indicator_type == "domain" else "") + ind.canonical_value
            if (
                inp.url_or_value != expected
                or activity.info().workflow_id != f"indicator-{inp.operation_id}"
            ):
                raise ValueError("invalid target")
        if not inp.operation_id:
            raise ValueError("Missing operation")
        await self._attempt(inp.operation_id)
        await asyncio.gather(
            self.bridge.collect(inp.indicator_id, inp.url_or_value, inp.egress_profile),
            self.bridge.enrich(inp.indicator_id, urlsplit(inp.url_or_value).hostname or ""),
        )

    @activity.defn
    async def persist_verified(self, inp: IndicatorWorkflowInput) -> str:
        if not inp.operation_id:
            raise ValueError("Missing operation")
        await self._attempt(inp.operation_id)
        oid = UUID(inp.operation_id)
        async with self.sessions() as session:
            rows = (
                await session.execute(
                    text("SELECT * FROM enclave_job WHERE operation_id=:oid"), dict(oid=oid)
                )
            ).mappings()
            jobs = {j.subject: j for j in rows}
            ind = await session.get(Indicator, UUID(inp.indicator_id))
        if ind is None or ind.is_whitelisted:
            raise ValueError("Indicator unavailable")
        job = jobs["collect.result"]
        result = CollectResult.model_validate(job.result)
        info = EnrichResult.model_validate(jobs["enrich.result"].result)
        manifest, size = await asyncio.to_thread(
            verify_capture, self.bridge.store, result, job.signer
        )
        cap = await asyncio.to_thread(hydrate, self.bridge.store, manifest, result)
        enr, ti = enrichment(info)
        # Stateless per-capture calculation. Authoritative records live in PostgreSQL.
        calc = CoreWorkflowActivities(enclave_bridge=self.bridge)
        async with self.sessions() as session:
            calc.state.bundles = {b.indicator_id: b for b in await previous_signals(session, ind)}
        pay = await calc.analyze_payment_activity(inp, cap)
        cnt = await calc.analyze_content_kit_activity(inp, cap)
        classification = await calc.classify_agent_activity(inp, cap, pay, cnt, ti)
        reg = RegistryResolution(
            inp.indicator_id,
            ind.canonical_value,
            ind.registry_status,
            ind.is_whitelisted,
            ind.complaint_count,
        )
        score = await calc.score_rules_activity(reg, enr, ti, pay, cnt)
        breakdown = calc.scoring_engine.score(score.input_snapshot)
        signals = IndicatorSignalBundle(
            indicator_id=inp.indicator_id,
            canonical_value=ind.canonical_value,
            indicator_type=ind.indicator_type,
            primary_category=classification.primary_category,
            ips=enr.ips,
            nameservers=enr.nameservers,
            cdn_providers=enr.cdn_providers,
            cert_fingerprints_or_sans=enr.cert_sans,
            gateway_merchant_ids=pay.merchant_ids,
            vpas=pay.vpas,
            favicon_mmh3=cnt.favicon_mmh3,
            dom_simhash=cnt.dom_simhash,
            screenshot_phash=cnt.screenshot_phash,
            text_embedding=cnt.text_embedding,
            evidence_ids=cap.evidence_ids,
        )
        snapshot = dict(
            payment=sorted(
                set(pay.vpas + pay.bank_accounts + pay.crypto_addresses + pay.merchant_ids)
            ),
            ips=sorted(enr.ips),
            http_status=result.http_status,
            dom=next(a.sha256 for a in manifest.artefacts if a.artifact_type == "dom_html"),
        )
        async with self.sessions.begin() as session:
            op = (
                (
                    await session.execute(
                        text("SELECT * FROM workflow_operation WHERE id=:id FOR UPDATE"),
                        dict(id=oid),
                    )
                )
                .mappings()
                .one()
            )
            if op.capture_id:
                return str(op.state)
            if op.state != "running" or op.indicator_id != ind.id:
                raise ValueError("closed operation")
            session.add(
                Capture(
                    id=manifest.capture_id,
                    job_id=result.job_id,
                    indicator_id=ind.id,
                    target_url=manifest.target_url,
                    final_url=manifest.final_url,
                    http_status=result.http_status,
                    captured_at=datetime.fromisoformat(manifest.captured_at_utc),
                )
            )
            await session.flush()
            for entry in manifest.artefacts:
                session.add(
                    Artifact(
                        capture_id=manifest.capture_id,
                        artifact_type=entry.artifact_type,
                        sha256=entry.sha256,
                        storage_uri=entry.storage_key,
                        size_bytes=entry.size_bytes,
                        quarantine_status="clean"
                        if entry.artifact_type.startswith(
                            ("screenshot", "dom_html", "visible_text")
                        )
                        else "pending",
                    )
                )
            session.add(
                Artifact(
                    capture_id=manifest.capture_id,
                    artifact_type="manifest",
                    sha256=result.manifest_sha256,
                    storage_uri=result.manifest_uri,
                    size_bytes=size,
                    ed25519_sig_hex=manifest.signature_hex,
                    quarantine_status="clean",
                )
            )
            for obs in info.observations:
                session.add(
                    Observation(
                        indicator_id=ind.id,
                        source=obs["source"],
                        observation_type=obs["observation_type"],
                        payload=obs["payload"],
                    )
                )
            cid = await persist_graph(session, ind, signals)
            assessment_id = None
            state = "review"
            if op.monitor_id:
                state = "completed"
                monitor = await session.get(MonitorJob, op.monitor_id, with_for_update=True)
                if monitor is None:
                    raise ValueError("Missing monitor")
                previous = (
                    (
                        await session.execute(
                            text("""SELECT snapshot,capture_id FROM workflow_operation
                   WHERE indicator_id=:iid AND snapshot IS NOT NULL
                   ORDER BY created_at DESC LIMIT 1"""),
                            dict(iid=ind.id),
                        )
                    )
                    .mappings()
                    .first()
                )
                if previous:
                    delta = {
                        k: {"old": previous.snapshot[k], "new": v}
                        for k, v in snapshot.items()
                        if previous.snapshot.get(k) != v
                    }
                    if delta:
                        session.add(
                            Alert(
                                id=oid,
                                monitor_job_id=monitor.id,
                                indicator_id=ind.id,
                                title="Monitored evidence changed",
                                severity="high" if "payment" in delta else "medium",
                                details=dict(
                                    diff=delta,
                                    previous_capture=str(previous.capture_id),
                                    capture=str(manifest.capture_id),
                                ),
                            )
                        )
                monitor.last_run_at = datetime.now(UTC)
                monitor.next_run_at = monitor.last_run_at + timedelta(
                    seconds=tier_schedule_for_level(monitor.tier)[2]
                )
            else:
                assessment_id = oid
                rationale = {
                    **asdict(score),
                    "classification": asdict(classification),
                    "payment": breakdown.payment.model_dump(mode="json"),
                    "overall": breakdown.overall.model_dump(mode="json"),
                    "capture_id": str(manifest.capture_id),
                    "evidence_analysis": {
                        key: bool(pay.scoring_context.get(key))
                        for key in ("qr_decoded", "ocr_detected")
                    },
                    "operation_id": str(oid),
                }
                session.add(
                    Assessment(
                        id=oid,
                        indicator_id=ind.id,
                        cluster_id=cid,
                        unit=ind.unit,
                        district=ind.district,
                        ruleset_version=score.ruleset_version,
                        fraud_category=classification.primary_category,
                        risk_score=score.overall_percentage,
                        rationale=rationale,
                    )
                )
            await session.flush()
            await session.execute(
                text("""UPDATE workflow_operation SET state=:state,capture_id=:cap,
              signals=CAST(:signals AS jsonb),snapshot=CAST(:snapshot AS jsonb),assessment_id=:aid
              WHERE id=:id"""),
                dict(
                    state=state,
                    cap=manifest.capture_id,
                    signals=signals.model_dump_json(),
                    snapshot=json.dumps(snapshot),
                    aid=assessment_id,
                    id=oid,
                ),
            )
            return state

    @activity.defn
    async def finish_review(
        self, inp: IndicatorWorkflowInput, signal: HumanVerificationSignal
    ) -> str:
        if not inp.operation_id:
            raise ValueError("Missing operation")
        await self._attempt(inp.operation_id)
        oid = UUID(inp.operation_id)
        async with self.sessions.begin() as session:
            op = (
                (
                    await session.execute(
                        text("SELECT * FROM workflow_operation WHERE id=:id FOR UPDATE"),
                        dict(id=oid),
                    )
                )
                .mappings()
                .one()
            )
            if op.state == "completed":
                return str(op.decision["decision"])
            if op.decision != asdict(signal) or op.state != "finalizing":
                raise ValueError("Verification does not match persisted decision")
            assessment = await session.get(Assessment, op.assessment_id)
            if assessment is None:
                raise ValueError("Missing assessment")
            if (
                assessment.verified_by != signal.verifier_id
                or assessment.verification_status != signal.decision
            ):
                raise ValueError("Review changed after dispatch")
            if signal.decision == "confirmed":
                tier, cron, seconds = tier_schedule_for_level(assessment.rationale["final_level"])
                await session.merge(
                    MonitorJob(
                        id=uuid5(op.indicator_id, "monitor"),
                        indicator_id=op.indicator_id,
                        tier=tier,
                        cadence_cron=cron,
                        enabled=True,
                        next_run_at=datetime.now(UTC) + timedelta(seconds=seconds),
                    )
                )
            elif signal.decision == "benign_false_positive":
                await session.execute(
                    update(MonitorJob)
                    .where(MonitorJob.indicator_id == op.indicator_id)
                    .values(enabled=False)
                )
            await session.execute(
                text("UPDATE workflow_operation SET state='completed' WHERE id=:id"), dict(id=oid)
            )
            return signal.decision

    @activity.defn
    async def mark_failed(self, oid: str, stage: str) -> None:
        async with self.sessions.begin() as session:
            if stage == "acquire_verified":
                await session.execute(
                    text("""UPDATE enclave_job SET error_code='result_timeout'
                  WHERE operation_id=:id AND received_at IS NULL"""),
                    dict(id=UUID(oid)),
                )
            await session.execute(
                text("""UPDATE workflow_operation SET state='failed',error_code=:stage
                WHERE id=:id AND state NOT IN ('completed','review')"""),
                dict(id=UUID(oid), stage=stage),
            )
