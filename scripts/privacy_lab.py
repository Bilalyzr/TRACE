"""Synthetic intake through local Chromium, mitmproxy, enrichment and inference."""

import asyncio
import json
import os
import secrets
import shutil
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import unquote

MARKERS = ("victim-secret-991", "victim-private-991", "private-narrative-991", "private-id-991")
PUBLIC = "sites/14-cluster-a"


def check(log):
    for _ in range(3):
        log = unquote(log).lower()
        if any(marker in log for marker in MARKERS):
            raise ValueError("Private fixture marker detected")


def request(flow):
    """mitmdump addon. Never echo request contents."""
    req = flow.request
    try:
        check(f"{req.pretty_url} {req.headers!r} {req.raw_content!r}")
        if req.method not in {"GET", "HEAD"} or req.raw_content:
            raise ValueError("Unexpected submission")
    except ValueError:
        print("PROXY_FAILURE", flush=True)
        raise
    if PUBLIC in req.pretty_url:
        print("PROXY_CONTROL", flush=True)


async def exercise(root):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread
    from unittest.mock import patch

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from feed_reader import Offline
    from trace_agents.llm_client import ConstrainedLLMClient
    from trace_worker_core.content.claims import detect_claims
    from trace_worker_core.ingest import prepare_ingest_batch
    from trace_worker_enclave import collector
    from trace_worker_enclave.worker import process_enrich_message

    from trace_domain import CollectRequest, EnrichRequest
    from trace_evidence import WORMStore, sign_nats_envelope

    logs = {name: [] for name in ("browser", "origin", "enrichment", "inference")}
    url = f"http://scam-range.test:8099/{PUBLIC}"
    email, vpa, note, case = MARKERS
    csv = (
        "Complaint ID,Crime Additional Information,Suspect Details,Complainant Email\n"
        f'{case},"{note} Victim {email}@example.invalid paid from {vpa}@okicici to '
        f'{url} via mule@ybl","{url}, mule@ybl",{email}@example.invalid\n'
    ).encode()
    store = WORMStore(root / "worm")
    batch = prepare_ingest_batch(
        csv, filename="synthetic.csv", worm_store=store, schema_confirmed=True
    )
    (row,) = batch.valid_rows
    urls = [
        i.canonical_value for i in row.extracted_indicators if i.canonical_value.startswith("http")
    ]
    assert set(urls) == {url}, "Unexpected promoted URL"
    job = CollectRequest.model_validate({"url": urls[0]})
    check(job.model_dump_json())

    class Endpoint(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, name, data, mime):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            logs[name].append(f"{self.requestline} {self.headers} {body!r}")
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self.reply("origin", f"<html><body>{PUBLIC}</body></html>".encode(), "text/html")

        def do_POST(self):
            self.reply(
                "inference", b'{"choices":[{"message":{"content":"{}"}}]}', "application/json"
            )

    with ExitStack() as stack:
        for addr in [("scam-range.test", 8099), ("127.0.0.1", 8081)]:
            server = stack.enter_context(HTTPServer(addr, Endpoint))
            Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        setup = collector._setup_context_guardrails

        async def observe(context, blocks):
            await setup(context, blocks)
            context.on(
                "request",
                lambda r: logs["browser"].append(
                    f"{r.method} {r.url} {r.headers} {r.post_data_buffer!r}"
                ),
            )

        with patch.object(collector, "_setup_context_guardrails", observe):
            capture = await collector.collect_url(
                str(job.url),
                job_id=job.job_id,
                proxy_url="http://mitmproxy-guard:8888",
                worm_store=store,
            )
        assert capture.http_status == 200 and PUBLIC in capture.visible_text
        await detect_claims(
            visible_text=capture.visible_text,
            dom_html=capture.dom_html,
            llm_client=ConstrainedLLMClient(base_url="http://127.0.0.1:8081"),
        )
        key = Ed25519PrivateKey.generate()
        env = sign_nats_envelope(
            subject="enrich.request",
            model=EnrichRequest(job_id=job.job_id, domain=job.url.host),
            private_key=key,
        )
        raw = env.model_dump_json()
        logs["enrichment"].append(raw)
        response = await process_enrich_message(
            raw.encode(),
            signing_key=Ed25519PrivateKey.generate(),
            trusted_keys={key.public_key().public_bytes_raw().hex()},
            enricher=Offline(),
        )
        assert json.loads(response)["payload"]["success"]
        logs["enrichment"].append(response.decode())
    for name, records in logs.items():
        combined = "\n".join(records)
        check(combined)
        assert ("scam-range.test" if name == "enrichment" else PUBLIC) in combined, name
        print(name, len(records), "records, zero private markers")


def run():
    from b7_api_lab import ROOT, docker

    for marker in MARKERS:
        try:
            check(marker.replace("-", "%252D"))
        except ValueError:
            continue
        raise AssertionError("Negative control missed")
    with ExitStack() as stack:
        net = docker("network", "create", "--internal", "privacy-" + secrets.token_hex(6))
        stack.callback(docker, "network", "rm", net)
        common = [
            "--pull=never",
            "--network",
            net,
            "-e",
            "TRACE_SYNTHETIC_RANGE=1",
            "-v",
            str(Path(__file__).resolve()) + ":/privacy_lab.py:ro",
        ]
        proxy = docker(
            "run",
            "-d",
            *common,
            "--network-alias",
            "mitmproxy-guard",
            "-v",
            str(ROOT / "deploy/compose/mitmproxy/egress_guard.py") + ":/guard.py:ro",
            "--entrypoint",
            "mitmdump",
            "mitmproxy/mitmproxy:11.0.0",
            "--listen-port",
            "8888",
            "-s",
            "/privacy_lab.py",
            "-s",
            "/guard.py",
        )
        stack.callback(docker, "rm", "-fv", proxy)
        runner = docker(
            "run",
            "-d",
            *common,
            "--network-alias",
            "scam-range.test",
            "-v",
            str(ROOT / "scripts/feed_reader.py") + ":/feed_reader.py:ro",
            "--entrypoint",
            "python",
            os.environ.get("TRACE_DASHBOARD_IMAGE", "trace-b4-release:local"),
            "/privacy_lab.py",
            "exercise",
        )
        stack.callback(docker, "rm", "-fv", runner)
        status = docker("wait", runner)
        # Inspect both streams before exposing any results. Keep raw traffic ephemeral.
        for container in (runner, proxy):
            log = subprocess.check_output(  # noqa: S603
                [shutil.which("docker") or "docker", "logs", container],
                stderr=subprocess.STDOUT,
                timeout=15,
                text=True,
            )
            check(log)
            if container == runner:
                result = log
            else:
                proxy_log = log
        assert status == "0", "Privacy fixture runner failed"
        assert "PROXY_CONTROL" in proxy_log and "PROXY_FAILURE" not in proxy_log
        for line in result.splitlines():
            if line.endswith("records, zero private markers"):
                print(line)
        print("proxy control observed, zero private markers or submissions")


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["exercise"]:
        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(exercise(Path(tmp)))
    else:
        run()
