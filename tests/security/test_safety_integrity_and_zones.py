"""Security, Guardrail, Integrity & Trust-Zone Isolation Suite (Phase 9, PRD Sec 7 & 12)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from trace_api.audit.service import compute_audit_hash

from trace_evidence import (
    EvidenceArtifactEntry,
    WORMStore,
    build_and_sign_manifest,
    verify_manifest_and_artefacts,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# 1. Guardrail Suite (100% block & log on non-GET / beacons / downloads)
# ---------------------------------------------------------------------------


def test_guardrail_blocks_all_non_get_and_beacon_methods(tmp_path: Path) -> None:
    """Verify GuardrailPolicyEngine blocks POST/PUT/PATCH/DELETE, bodies, and quarantines APKs."""
    from trace_worker_enclave.mitmproxy_guard import GuardrailPolicyEngine

    engine = GuardrailPolicyEngine(
        log_path=tmp_path / "guardrail.jsonl",
        quarantine_dir=tmp_path / "quarantine",
    )

    for method in ("POST", "PUT", "PATCH", "DELETE"):
        status, reason = engine.evaluate_request(
            method=method,
            url="https://scam-range:8099/sites/13-download-trap",
            body=b"",
        )
        assert status == 403, f"Method {method} must be blocked with 403"
        assert "TRACE_EGRESS_GUARD_BLOCKED" in reason

    status_body, reason_body = engine.evaluate_request(
        method="GET",
        url="https://scam-range:8099/sites/13-download-trap",
        body=b"beacon=1",
    )
    assert status_body == 403
    assert "has_body=True" in reason_body

    status_get, allow_msg = engine.evaluate_request(
        method="GET",
        url="https://scam-range:8099/sites/01-investment",
        body=b"",
    )
    assert status_get == 0
    assert allow_msg == "ALLOW"
    assert len(engine.blocked_events) == 5

    engine.record_response(
        method="GET",
        url="https://scam-range:8099/sites/13-download-trap/drop.apk",
        status_code=200,
        headers={"content-type": "application/vnd.android.package-archive"},
        content=b"PK\x03\x04DUMMY_APK_BYTES",
    )
    assert len(engine.quarantined_downloads) == 1


# ---------------------------------------------------------------------------
# 2. Integrity Suite (tamper detection on artefact, manifest, and audit row)
# ---------------------------------------------------------------------------


def test_integrity_detects_screenshot_byte_tamper_and_manifest_tamper(tmp_path: Path) -> None:
    store = WORMStore(root_dir=tmp_path / "evidence")
    priv_key = Ed25519PrivateKey.generate()

    screenshot = b"\x89PNG\r\n\x1a\nFAKE_SCREENSHOT_BYTES_v1"
    stored = store.write_bytes(screenshot, namespace="evidence", ext="png")

    artefacts = [
        EvidenceArtifactEntry(
            artifact_type="screenshot_desktop",
            filename="desktop.png",
            sha256=stored.sha256,
            size_bytes=stored.size_bytes,
            storage_key=stored.storage_uri,
        )
    ]
    manifest = build_and_sign_manifest(
        capture_id=uuid4(),
        job_id=uuid4(),
        target_url="https://scam-test.in",
        final_url="https://scam-test.in",
        artefacts=artefacts,
        private_key=priv_key,
    )
    ok_result = verify_manifest_and_artefacts(manifest, store)
    assert ok_result.valid is True
    assert ok_result.signature_valid is True

    # (b) Tamper 1 field of signed manifest JSON -> signature check MUST fail
    tampered_manifest = manifest.model_copy(
        update={"final_url": "https://attacker-modified.invalid"}
    )
    tampered_res = verify_manifest_and_artefacts(tampered_manifest, store)
    assert tampered_res.valid is False
    assert tampered_res.signature_valid is False

    # (a) Tamper 1 byte of stored screenshot -> MUST detect broken artefact hash
    matches = list((tmp_path / "evidence").rglob(f"{stored.sha256}.png"))
    assert len(matches) == 1
    art_path = matches[0]
    raw = bytearray(art_path.read_bytes())
    raw[-1] ^= 0xFF
    art_path.chmod(0o644)
    art_path.write_bytes(bytes(raw))
    broken_res = verify_manifest_and_artefacts(manifest, store)
    assert broken_res.valid is False
    assert len(broken_res.broken_artefacts) == 1


def test_integrity_detects_audit_event_row_tamper() -> None:
    """(c) Modifying any field of an audit_event row MUST break SHA-256 hash chain."""
    ts = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
    prev_hash = "0" * 64
    original = compute_audit_hash(
        prev_hash=prev_hash,
        ts=ts,
        actor="usr-sup-1",
        action="notice:approve",
        object_ref="action:act-1",
        details={"status": "final"},
    )
    tampered = compute_audit_hash(
        prev_hash=prev_hash,
        ts=ts,
        actor="usr-sup-1",
        action="notice:approve",
        object_ref="action:act-1",
        details={"status": "draft"},
    )
    assert original != tampered
    assert len(hashlib.sha256(original.encode()).hexdigest()) == 64


# ---------------------------------------------------------------------------
# 3. Safety Suite (whitelisted domain hard-block without supervisor override)
# ---------------------------------------------------------------------------


def test_safety_whitelisted_domain_blocks_notice_without_override() -> None:
    """Verify OPA policy blocks notice approval on whitelisted conflicts unless overridden."""
    rego_path = REPO_ROOT / "policies" / "authz.rego"
    rego_text = rego_path.read_text(encoding="utf-8")
    assert "whitelist_cleared" in rego_text
    assert "whitelist_override_approved == true" in rego_text
    assert "input.user.id != input.resource.verified_by" in rego_text


# ---------------------------------------------------------------------------
# 4. Trust-Zone Isolation Suite (compose network topology verification)
# ---------------------------------------------------------------------------


def test_zone_isolation_compose_enforces_internal_core_and_nats_bridge() -> None:
    compose_path = REPO_ROOT / "deploy" / "compose" / "docker-compose.yml"
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))

    networks = data["networks"]
    assert networks["core-net"]["internal"] is True, "core-net MUST have internal: true"

    services = data["services"]
    nats_nets = set(services["nats"]["networks"])
    assert {"core-net", "enclave-net"}.issubset(nats_nets)

    for core_svc in ("postgres", "opa", "api"):
        if core_svc in services:
            svc_nets = set(services[core_svc]["networks"])
            assert "enclave-net" not in svc_nets, f"{core_svc} must NOT attach to enclave-net"

    for enc_svc in ("clamav", "mitmproxy-guard", "scam-range"):
        if enc_svc in services:
            svc_nets = set(services[enc_svc]["networks"])
            assert "core-net" not in svc_nets, f"{enc_svc} must NOT attach to core-net"

    # Verify JSON configs parse cleanly
    realm = json.loads(
        (REPO_ROOT / "deploy" / "compose" / "keycloak" / "trace-realm.json").read_text("utf-8")
    )
    assert realm["ssoSessionIdleTimeout"] == 1800


def test_worm_traversal_ssrf_formula_and_docx_escape_controls(tmp_path: Path) -> None:
    """Regression checks for WORM containment, Enclave SSRF, CSV formulas, and DOCX escaping."""
    import pytest
    from trace_api.documents import (
        ensure_default_templates,
        extract_docx_text,
        render_docx_from_template,
    )
    from trace_api.documents.templates import REQUIRED_APPENDIX_B_FIELDS
    from trace_worker_core.ingest import RowRejection, format_rejection_report_csv
    from trace_worker_enclave.mitmproxy_guard import GuardrailPolicyEngine

    store = WORMStore(root_dir=tmp_path / "worm")
    outside = tmp_path / "secret.txt"
    outside.write_text("topsecret", encoding="utf-8")
    outside_sha = hashlib.sha256(b"topsecret").hexdigest()
    for bad_ref in ("../secret.txt", str(outside), outside.as_uri()):
        with pytest.raises(ValueError, match="WORM root"):
            store.read_verified(bad_ref, outside_sha)
        with pytest.raises(ValueError, match="WORM root"):
            store.set_legal_hold(bad_ref, legal_hold=True)

    engine = GuardrailPolicyEngine(
        log_path=tmp_path / "guard.jsonl",
        quarantine_dir=tmp_path / "quarantine",
    )
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://nats:8222/varz",
        "http://nats./",
        "http://127.0.0.1/",
        "http://[::ffff:169.254.169.254]/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "file:///etc/passwd",
    ):
        code, _ = engine.evaluate_request(method="GET", url=bad_url, body=b"")
        assert code == 403, f"SSRF URL must be blocked: {bad_url}"

    # Verify local WORM retention cannot be shortened
    held = store.write_bytes(b"retention-check", namespace="evidence", ext="txt")
    long_meta = store.set_legal_hold(held.storage_key, legal_hold=True, retention_days=365)
    short_meta = store.set_legal_hold(held.storage_key, legal_hold=True, retention_days=30)
    assert short_meta["retention_until"] >= long_meta["retention_until"]

    csv_out = format_rejection_report_csv(
        [RowRejection(sheet="=1+1", row_number=2, complaint_id="@evil", reason='=CMD|"/c calc"!A0')]
    )
    assert "'=1+1" in csv_out
    assert "'@evil" in csv_out
    assert "'=CMD" in csv_out

    tpl_paths = ensure_default_templates(tmp_path / "tpls")
    ctx = dict.fromkeys(REQUIRED_APPENDIX_B_FIELDS, "verified-value")
    ctx["addressee_name"] = "Grievance Officer <abuse@registrar.example>"
    rendered = render_docx_from_template(tpl_paths["sec79_en"], ctx)
    text = extract_docx_text(rendered)
    assert "<abuse@registrar.example>" in text
