"""Joined local acceptance worker. Only the disposable Scam Range loopback origin is reachable."""

import asyncio
import os
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import nats
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from playwright.async_api import async_playwright
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from temporalio.client import Client
from temporalio.worker import Worker
from trace_worker_core.dispatch import dispatch_one, schedule_due
from trace_worker_core.durable_activities import DurableActivities
from trace_worker_core.durable_bridge import DurableBridge
from trace_worker_core.workflows.workflows import IndicatorWorkflow
from trace_worker_enclave.collector import _build_warc_bytes
from trace_worker_enclave.nats_bridge import decode_collect_request, decode_enrich_request

from trace_domain import CollectResult, EnrichResult
from trace_evidence import (
    EvidenceArtifactEntry,
    WORMStore,
    build_and_sign_manifest,
    sign_nats_envelope,
)

ALLOWED = {"/sites/06-upi-qr", "/sites/14-cluster-a", "/sites/14-cluster-b", "/sites/14-cluster-c"}


async def run(nport, tport, sp, key, stop, ready, changed, chromium):
    store = WORMStore()
    engine = create_async_engine(os.environ["TRACE_DATABASE_URL"])
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    core_key = Ed25519PrivateKey.generate()
    trusted = {core_key.public_key().public_bytes_raw().hex()}
    signer = {key.public_key().public_bytes_raw().hex()}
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
    origin = f"http://127.0.0.1:{sp}"
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(executable_path=chromium, headless=True)

        async def respond(msg):
            kind = msg.subject.split(".")[0]
            if kind == "enrich":
                req = decode_enrich_request(msg.data, trusted_keys=trusted)
                assert req.domain == "scam-range.test"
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
            else:
                req = decode_collect_request(msg.data, trusted_keys=trusted)
                target = str(req.url)
                parsed = urlsplit(target)
                if (
                    parsed.hostname != "scam-range.test"
                    or parsed.port != 8099
                    or parsed.path not in ALLOWED
                    or parsed.query
                ):
                    raise ValueError("Unexpected lab target")
                entries = []

                def put(kind, name, data):
                    obj = store.write_bytes(data, ext=name.rsplit(".", 1)[-1])
                    entries.append(
                        EvidenceArtifactEntry(
                            artifact_type=kind,
                            filename=name,
                            storage_key=obj.storage_key,
                            sha256=obj.sha256,
                            size_bytes=obj.size_bytes,
                        )
                    )

                with tempfile.TemporaryDirectory() as temp:
                    har = Path(temp) / "page.har"
                    for profile, size in (
                        ("desktop", {"width": 1100, "height": 800}),
                        ("in-mobile", {"width": 390, "height": 844}),
                    ):
                        options = (
                            {"viewport": size, "record_har_path": str(har)}
                            if profile == "desktop"
                            else {"viewport": size}
                        )
                        ctx = await browser.new_context(**options)
                        try:

                            async def route(r):
                                u = urlsplit(r.request.url)
                                if f"{u.scheme}://{u.netloc}" == origin:
                                    await r.continue_()
                                else:
                                    await r.abort()

                            await ctx.route("**/*", route)
                            page = await ctx.new_page()
                            response = await page.goto(
                                origin + parsed.path, wait_until="networkidle", timeout=15000
                            )
                            assert (
                                response
                                and response.status == 200
                                and page.url.startswith(origin + "/")
                            )
                            if changed.is_set() and parsed.path.endswith("cluster-a"):
                                await page.evaluate("""() => {
                                    document.querySelectorAll('code').forEach(e=>{
                                    if(e.textContent.includes('apexcollect99@ybl'))
                                    e.textContent='changed@okaxis';}); }""")
                            put(
                                f"screenshot_{profile.replace('-', '_')}_full",
                                profile + ".png",
                                await page.screenshot(full_page=True),
                            )
                            if profile == "desktop":
                                dom = await page.content()
                                put("dom_html", "dom.html", dom.encode())
                                put(
                                    "visible_text",
                                    "visible.txt",
                                    (await page.locator("body").inner_text()).encode(),
                                )
                                put(
                                    "warc",
                                    "capture.warc.gz",
                                    _build_warc_bytes(
                                        target, 200, await response.all_headers(), dom
                                    ),
                                )
                                if "cluster-" in parsed.path:
                                    favicon = await page.request.get(
                                        origin + "/static/cluster/favicon.ico"
                                    )
                                    put("favicon", "favicon.ico", await favicon.body())
                        finally:
                            await ctx.close()
                    put("har", "network.har", har.read_bytes())
                manifest = build_and_sign_manifest(
                    capture_id=uuid4(),
                    job_id=req.job_id,
                    target_url=target,
                    final_url=target,
                    artefacts=entries,
                    private_key=key,
                )
                ref = store.write_bytes(manifest.model_dump_json().encode(), ext="json")
                result = CollectResult(
                    job_id=req.job_id,
                    url=req.url,
                    success=True,
                    http_status=200,
                    final_url=target,
                    manifest_uri=ref.storage_key,
                    manifest_sha256=ref.sha256,
                )
            subject = f"{kind}.result"
            signed = sign_nats_envelope(subject=subject, model=result, private_key=key)
            await enclave.jetstream().publish(subject, signed.model_dump_json().encode())
            await msg.ack()

        for kind in ("collect", "enrich"):
            await enclave.jetstream().subscribe(
                f"{kind}.request",
                stream=f"{kind.upper()}_REQUEST",
                queue=f"enclave_{kind}",
                manual_ack=True,
                cb=respond,
            )
        bridge = DurableBridge(sessions, core.jetstream(), core_key, signer, store, timeout=60)
        await bridge.subscribe()
        acts = DurableActivities(sessions, bridge)
        async with Worker(
            client,
            task_queue="trace-core-queue",
            workflows=[IndicatorWorkflow],
            activities=[
                acts.acquire_verified,
                acts.persist_verified,
                acts.finish_review,
                acts.mark_failed,
            ],
        ):
            ready.set()
            while not stop.is_set():
                await schedule_due(sessions)
                for _ in range(10):
                    if not await dispatch_one(sessions, client):
                        break
                await asyncio.sleep(0.25)
        await browser.close()
    for nc in (core, enclave, admin):
        await nc.drain()
    await engine.dispose()


async def due(indicator_id):
    engine = create_async_engine(os.environ["TRACE_DATABASE_URL"])
    try:
        async with engine.begin() as conn:
            result = await conn.execute(
                text("""UPDATE monitor_job SET next_run_at=now()
                WHERE indicator_id=:id AND enabled AND EXISTS(SELECT 1 FROM indicator i
                WHERE i.id=monitor_job.indicator_id AND i.unit='lab' AND i.district='north')"""),
                {"id": indicator_id},
            )
            if result.rowcount != 1:
                raise ValueError("Monitor unavailable")
    finally:
        await engine.dispose()
