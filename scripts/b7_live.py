"""Disposable loopback acceptance realm and synthetic B7 records, invoked by b7_api_lab."""

import asyncio
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import uuid4

import httpx

ROOT = Path(__file__).resolve().parents[1]


def realm(folder, joined=False):
    data = json.loads((ROOT / "deploy/compose/keycloak/trace-realm.json").read_text())
    data["realm"] = "trace-b7-test"
    client = data["clients"][0]
    client["webOrigins"] = ["http://127.0.0.1:4187"]
    client["redirectUris"] = ["http://127.0.0.1:4187/auth/callback"]
    data["users"] = []
    roles = [(entry["name"], entry["name"]) for entry in data["roles"]["realm"]]
    if joined:
        roles.extend([("analyst_north", "analyst"), ("missing_scope", "analyst")])
    for role, realm_role in roles:
        user = "b7-" + role
        district = "south" if role == "analyst" else "north"
        password = "B7!a" + secrets.token_hex(20)
        otp = secrets.token_hex(10)
        os.environ["B7_" + role + "_PASSWORD"] = password
        os.environ["B7_" + role + "_OTP"] = otp
        data["users"].append(
            {
                "id": str(uuid4()),
                "username": user,
                "enabled": True,
                "firstName": "Test",
                "lastName": role,
                "email": user + "@example.invalid",
                "emailVerified": True,
                "attributes": {"district": [district], "unit": ["lab"]}
                if role != "missing_scope"
                else {"unit": ["lab"]},
                "realmRoles": [realm_role],
                "credentials": [
                    {"type": "password", "value": password, "temporary": False},
                    {
                        "type": "otp",
                        "secretData": json.dumps({"value": otp}),
                        "credentialData": json.dumps(
                            {
                                "subType": "totp",
                                "digits": 6,
                                "counter": 0,
                                "period": 30,
                                "algorithm": "HmacSHA1",
                            }
                        ),
                    },
                ],
            }
        )
    (folder / "trace-b7-test-realm.json").write_text(json.dumps(data))
    return {u["username"]: u["id"] for u in data["users"]}


async def seed_graph(db, center, capture, scope):
    """Send fixture measurements through the same extractor and writes as the worker."""
    from sqlalchemy import text
    from trace_api.db.models import Capture, Indicator
    from trace_worker_core.durable_activities import persist_graph

    from trace_graph import IndicatorSignalBundle

    shared = dict(
        ips=["192.0.2.10"],
        historical_ips=["198.51.100.7"],
        nameservers=["ns.fixture.test"],
        cert_fingerprints_or_sans=["fp:abc123"],
        registrant_pattern="fixture-org-42",
        gateway_merchant_ids=["DEMO42"],
        vpas=["shared@demo"],
        favicon_mmh3=424242,
        dom_simhash="f" * 16,
        screenshot_phash="a" * 16,
        text_embedding=[0.9, 0.1, 0.0, 0.2],
    )
    for name in ("peer", "host-a", "host-b"):
        url = f"https://{name}.test"
        ind = Indicator(id=uuid4(), indicator_type="url", canonical_value=url, **scope)
        db.add(ind)
        await db.flush()
        cap = Capture(
            id=uuid4(),
            indicator_id=ind.id,
            job_id=uuid4(),
            target_url=url,
            final_url=url,
            http_status=200,
        )
        db.add(cap)
        await db.flush()
        if name == "host-a":
            os.environ["B7_HOST"] = str(ind.id)
        props = (
            shared if name == "peer" else dict(ips=["203.0.113.9"], cdn_providers=["cloudflare"])
        )
        signals = IndicatorSignalBundle(
            indicator_id=str(ind.id), canonical_value=url, evidence_ids=[str(cap.id)], **props
        )
        await db.execute(
            text("""INSERT INTO workflow_operation
            (id,logical_key,indicator_id,provenance,state,capture_id,signals)
            VALUES (:id,:key,:iid,'fixture','completed',:cap,CAST(:signals AS jsonb))"""),
            dict(
                id=uuid4(),
                key=str(uuid4()),
                iid=ind.id,
                cap=cap.id,
                signals=signals.model_dump_json(),
            ),
        )
    signals = IndicatorSignalBundle(
        indicator_id=str(center.id),
        canonical_value=center.canonical_value,
        redirect_targets=["peer.test"],
        page_references=["peer.test"],
        evidence_ids=[str(capture.id)],
        **shared,
    )
    await persist_graph(db, center, signals)


async def seed_dashboard(db, ind, assessment, scope, uid):
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import text
    from trace_api.db.models import Alert, Assessment, Complaint, Indicator, Mention, Verification

    now = datetime.now(UTC)
    assessment.rationale = {**assessment.rationale, "final_level": "high"}
    db.add(
        Verification(
            assessment_id=assessment.id,
            verifier_id=uid,
            decision="confirmed",
            verified_at=now - timedelta(minutes=5),
        )
    )
    pending = Indicator(
        id=uuid4(), indicator_type="url", canonical_value="http://pending.test/job", **scope
    )
    complaint = Complaint(id=uuid4(), external_ref="DS-002", ncrp_id="DS-002", **scope)
    db.add_all([pending, complaint])
    await db.flush()
    review = Assessment(
        id=uuid4(),
        indicator_id=pending.id,
        fraud_category="other_cyber_fraud",
        verification_status="pending",
        rationale={"overall": {"insufficient_evidence": True}},
        **scope,
    )
    db.add_all(
        [
            review,
            Mention(complaint_id=complaint.id, indicator_id=pending.id, mention_role="suspect"),
            Alert(
                indicator_id=ind.id, title="Synthetic payment change", severity="high", details={}
            ),
        ]
    )
    await db.flush()
    for row, state in ((assessment, "completed"), (review, "review")):
        await db.execute(
            text("""INSERT INTO workflow_operation
            (id,logical_key,indicator_id,assessment_id,provenance,state,created_at)
            VALUES (:id,:key,:iid,:aid,'batch',:state,:created)"""),
            dict(
                id=uuid4(),
                key=str(uuid4()),
                iid=row.indicator_id,
                aid=row.id,
                state=state,
                created=now - timedelta(minutes=15),
            ),
        )
    os.environ["B7_PENDING"] = str(pending.id)


async def seed(users):
    from io import BytesIO

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from PIL import Image
    from trace_api.db.models import (
        Artifact,
        Assessment,
        Capture,
        Complaint,
        Edge,
        Indicator,
        Mention,
        Verification,
    )
    from trace_api.db.session import get_app_sessionmaker

    from trace_evidence import EvidenceArtifactEntry, WORMStore, build_and_sign_manifest

    key = Ed25519PrivateKey.generate()
    os.environ["TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX"] = key.public_key().public_bytes_raw().hex()
    async with get_app_sessionmaker()() as db:
        lab = os.environ.get("TRACE_CA03_LAB") == "1"
        cases = (
            ["trusted", "missing", "quarantined", "damaged", "outside"]
            if lab
            else ["north", "south"]
        )
        for case in cases:
            district = "south" if case in ("south", "outside") else "north"
            role = "supervisor" if district == "north" else "analyst"
            uid = users["b7-" + role]
            scope = {"unit": "lab", "district": district}
            url = f"https://b7-{case}.invalid.in/fixture"
            ind = Indicator(id=uuid4(), indicator_type="url", canonical_value=url, **scope)
            c = Complaint(id=uuid4(), external_ref="B7-" + case, ncrp_id="B7-" + case, **scope)
            db.add_all([ind, c])
            await db.flush()
            cap = Capture(
                id=uuid4(),
                indicator_id=ind.id,
                job_id=uuid4(),
                target_url=url,
                final_url=url,
                http_status=200,
            )
            a = Assessment(
                id=uuid4(),
                indicator_id=ind.id,
                fraud_category="other_cyber_fraud",
                verification_status="confirmed",
                verified_by=uid,
                risk_score=85,
                **scope,
            )
            db.add_all(
                [cap, a, Mention(complaint_id=c.id, indicator_id=ind.id, mention_role="suspect")]
            )
            await db.flush()
            store = WORMStore()
            entries = []
            for profile, color in [("desktop", "blue"), ("in_mobile", "green")]:
                buf = BytesIO()
                Image.new("RGB", (60 + cases.index(case) if lab else 60, 40), color).save(
                    buf, format="PNG"
                )
                stored = store.write_bytes(buf.getvalue(), namespace="evidence", ext="png")
                uri, key_ref = stored.storage_uri, stored.storage_key
                if lab and profile == "desktop":
                    os.environ["CA03_" + case] = json.dumps(
                        [str(ind.id), str(cap.id), stored.sha256]
                    )
                    if case in ("missing", "damaged"):
                        # Isolate failed replicas from the original signed files.
                        replica = store.root / f"{cap.id}.png"
                        if case == "damaged":
                            with replica.open("xb") as out:
                                out.write(buf.getvalue()[:-1] + b"!")
                        uri = replica.as_uri()
                        key_ref = replica.name
                kind = f"screenshot_{profile}_full"
                entries.append(
                    EvidenceArtifactEntry(
                        artifact_type=kind,
                        filename=profile + ".png",
                        sha256=stored.sha256,
                        size_bytes=stored.size_bytes,
                        storage_key=key_ref,
                    )
                )
                db.add(
                    Artifact(
                        capture_id=cap.id,
                        artifact_type=kind,
                        sha256=stored.sha256,
                        storage_uri=uri,
                        size_bytes=stored.size_bytes,
                        quarantine_status="quarantined" if case == "quarantined" else "clean",
                    )
                )
            signed = build_and_sign_manifest(
                capture_id=cap.id,
                job_id=cap.job_id,
                target_url=url,
                final_url=url,
                artefacts=entries,
                private_key=key,
            )
            stored = store.write_bytes(
                signed.model_dump_json().encode(), namespace="evidence", ext="json"
            )
            db.add(
                Artifact(
                    capture_id=cap.id,
                    artifact_type="manifest",
                    sha256=stored.sha256,
                    storage_uri=stored.storage_uri,
                    size_bytes=stored.size_bytes,
                    quarantine_status="clean",
                )
            )
            a.rationale = {
                "capture_id": str(cap.id),
                "overall": {
                    "flags": [
                        {
                            "id": "P13",
                            "evidence_id": str(cap.id),
                            "group": "overall",
                            "description": "Synthetic citation",
                            "triggered": True,
                            "weight": 1,
                            "applicable": True,
                        }
                    ]
                },
                "evidence_analysis": {"qr_decoded": True, "ocr_detected": True},
            }
            if os.environ.get("TRACE_DASHBOARD_LAB") == "1" and district == "north":
                os.environ["B7_INDICATOR"] = str(ind.id)
                await seed_dashboard(db, ind, a, scope, uid)
                break
            db.add(Verification(assessment_id=a.id, verifier_id=uid, decision="confirmed"))
            if lab:
                continue
            os.environ["B7_INDICATOR" if district == "north" else "B7_OTHER"] = str(ind.id)
            if district == "north" and os.environ.get("TRACE_GRAPH_LAB") == "1":
                await seed_graph(db, ind, cap, scope)
            elif district == "north":
                peer = Indicator(
                    id=uuid4(),
                    indicator_type="url",
                    canonical_value="https://peer.invalid.in",
                    **scope,
                )
                db.add(peer)
                await db.flush()
                edge = Edge(
                    id=uuid4(),
                    src_indicator_id=ind.id,
                    dst_indicator_id=peer.id,
                    edge_type="favicon_mmh3",
                    strength="weak",
                    weight=0.6,
                    evidence_ref={"src_evidence_ids": [str(cap.id)]},
                )
                db.add(edge)
                os.environ["B7_GRAPH_EDGE"] = str(edge.id)
        await db.commit()


def run(stack, start, docker, *, joined=False):
    folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    users = realm(folder, joined)
    kc, kport = start(
        8080,
        "-v",
        str(folder) + ":/opt/keycloak/data/import:ro",
        "quay.io/keycloak/keycloak:26.0",
        "start-dev",
        "--import-realm",
    )
    issuer = f"http://127.0.0.1:{kport}/realms/trace-b7-test"
    os.environ.update(
        VITE_OIDC_ISSUER=issuer,
        TRACE_OIDC_ISSUER=issuer,
        TRACE_OIDC_JWKS_URL=issuer + "/protocol/openid-connect/certs",
        POSTGRES_PWD=os.environ["POSTGRES_PASSWORD"],
    )
    if joined:
        options = []
        for role in ("ADMIN", "CORE", "ENCLAVE"):
            env = f"NATS_{role}_PASSWORD"
            os.environ[env] = "T" + secrets.token_hex(20)
            options.extend(["-e", env])
        nc, nport = start(
            4222,
            *options,
            "-p",
            "127.0.0.1::8222",
            "-v",
            str(ROOT / "deploy/compose/nats/nats-server.conf") + ":/broker.conf:ro",
            "nats:2.10-alpine",
            "-c",
            "/broker.conf",
        )
        np = docker("port", nc, "8222").split(":")[-1]
    else:
        _, np = start(8222, "nats:2.10-alpine", "-js", "-m", "8222")
    _, sp = start(8099, "trace-scam-range:latest")
    temporal, tport = start(
        7233,
        "-e",
        "DB=postgres12",
        "-e",
        "POSTGRES_SEEDS=db",
        "-e",
        "POSTGRES_USER=postgres",
        "-e",
        "POSTGRES_PWD",
        "-e",
        "DB_PORT=5432",
        "-e",
        "NUM_HISTORY_SHARDS=4",
        "temporalio/auto-setup:1.25.2",
    )
    os.environ.update(
        B7_NATS_HEALTH=f"http://127.0.0.1:{np}/healthz",
        B7_SCAM_RANGE_HEALTH=f"http://127.0.0.1:{sp}/healthz",
    )
    asyncio.run(seed(users))
    from trace_evidence import WORMStore

    def check_temporal():
        address = docker(
            "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", temporal
        )
        docker(
            "exec",
            temporal,
            "temporal",
            "operator",
            "namespace",
            "describe",
            "--address",
            address + ":7233",
            "--namespace",
            "default",
        )

    if joined:
        directory = folder / "lab-addressees.yaml"
        directory.write_text(
            "registrars:\n  default:\n    name: Synthetic Lab Registrar\n"
            "    role: Lab Registrar\n    email: review@scam-range.test\n",
            encoding="utf-8",
        )
        os.environ["TRACE_ADDRESSEES_PATH"] = str(directory)
        from b76_worker import run as worker_run
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        key = Ed25519PrivateKey.generate()
        os.environ["TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX"] += (
            "," + key.public_key().public_bytes_raw().hex()
        )
        os.environ["TRACE_SYNTHETIC_RANGE"] = "1"
        os.environ["B76_JOINED"] = "1"
        os.environ["B76_CONTROL_TOKEN"] = secrets.token_hex(24)
        chromium = subprocess.check_output(  # noqa: S603
            [
                shutil.which("node") or "node",
                "-e",
                "console.log(require('playwright').chromium.executablePath())",
            ],
            cwd=ROOT / "apps/web",
            text=True,
        ).strip()
        for _ in range(80):
            try:
                check_temporal()
                break
            except subprocess.CalledProcessError:
                time.sleep(2)
        else:
            raise RuntimeError("Temporal not ready")
        stop, ready, changed = threading.Event(), threading.Event(), threading.Event()
        errors = []

        def work():
            try:
                asyncio.run(worker_run(nport, tport, sp, key, stop, ready, changed, chromium))
            except Exception as exc:
                errors.append(exc)
                ready.set()

        thread = threading.Thread(target=work, daemon=True)
        thread.start()

        def finish():
            stop.set()
            thread.join(timeout=90)
            if thread.is_alive() or errors:
                raise RuntimeError("Acceptance worker failed") from (errors[0] if errors else None)

        stack.callback(finish)
        if not ready.wait(120) or errors:
            raise RuntimeError("Acceptance worker failed to start") from (
                errors[0] if errors else None
            )

    class Probe(BaseHTTPRequestHandler):
        def do_POST(self):
            from uuid import UUID

            if (
                not joined
                or self.path != "/monitor"
                or self.headers.get("Authorization")
                != "Bearer " + os.environ.get("B76_CONTROL_TOKEN", "")
            ):
                self.send_response(403)
                self.end_headers()
                return
            try:
                from b76_worker import due

                value = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                changed.clear() if changed.is_set() else changed.set()
                asyncio.run(due(UUID(value["indicator_id"])))
                self.send_response(200)
            except Exception:
                self.send_response(409)
            self.end_headers()

        def do_GET(self):
            try:
                if self.path == "/temporal":
                    check_temporal()
                elif self.path == "/evidence":
                    store = WORMStore()
                    value = store.write_bytes(b"b7-probe", namespace="evidence", ext="txt")
                    if store.read_verified(value.storage_uri, value.sha256) != b"b7-probe":
                        raise ValueError("read-back failed")
                else:
                    raise ValueError("Unknown service")
                self.send_response(200)
            except Exception:
                self.send_response(503)
            self.end_headers()

    server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Probe))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    base = f"http://127.0.0.1:{server.server_port}"
    os.environ.update(
        B7_TEMPORAL_HEALTH=base + "/temporal",
        B7_EVIDENCE_HEALTH=base + "/evidence",
        B76_CONTROL=base + "/monitor",
    )
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    os.environ["TRACE_TEST_API"] = f"http://127.0.0.1:{port}"
    api = subprocess.Popen(  # noqa: S603
        [
            sys.executable,
            "-m",
            "uvicorn",
            "trace_api.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--no-access-log",
        ]
    )
    stack.callback(api.wait, timeout=15)
    stack.callback(api.terminate)
    with httpx.Client(timeout=4) as client:
        for _ in range(100):
            try:
                if (
                    client.get(issuer + "/.well-known/openid-configuration").is_success
                    and client.get(os.environ["TRACE_TEST_API"] + "/v1/health").json()["status"]
                    == "ok"
                ):
                    break
            except httpx.HTTPError:
                pass
            if docker("inspect", "-f", "{{.State.Running}}", kc) != "true":
                raise RuntimeError("Isolated Keycloak exited")
            time.sleep(2)
        else:
            raise RuntimeError("Isolated authentication services unavailable")
    subprocess.run(  # noqa: S603
        [
            shutil.which("node") or "node",
            "node_modules/@playwright/test/cli.js",
            "test",
            "--config",
            "playwright.live.config.ts",
            "--reporter=list",
        ],
        cwd=ROOT / "apps/web",
        check=True,
    )
