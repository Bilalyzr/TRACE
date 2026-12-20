"""Phase 4 Verification Gate: Playwright + mitmproxy-guard + Scam Range #10-#13 + ClamAV."""

from __future__ import annotations

import json
import os
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from trace_worker_enclave.collector import collect_url
from trace_worker_enclave.quarantine import QuarantineScanner

from trace_domain import FailureCode
from trace_evidence import WORMStore, verify_manifest_and_artefacts

pytestmark = pytest.mark.skipif(
    os.environ.get("TRACE_RUN_ENCLAVE_INTEGRATION_TESTS") != "1",
    reason="Requires live Enclave containers: mitmproxy-guard, clamav, scam-range",
)


def _scam_range_base() -> str:
    return os.environ.get("TRACE_SCAM_RANGE_URL", "http://scam-range:8099").rstrip("/")


def _proxy_url() -> str:
    return os.environ.get("TRACE_MITMPROXY_URL", "http://mitmproxy-guard:8888")


@pytest.mark.asyncio
async def test_scam_range_10_cloaked_indian_mobile_capture(tmp_path: Path) -> None:
    store = WORMStore(tmp_path / "worm10")
    scanner = QuarantineScanner(tmp_path / "q10")
    key = Ed25519PrivateKey.generate()

    out = await collect_url(
        f"{_scam_range_base()}/sites/10-cloaked",
        egress_profile="in-mobile",
        proxy_url=_proxy_url(),
        worm_store=store,
        quarantine_scanner=scanner,
        signing_key=key,
        capture_desktop_and_mobile=True,
    )
    assert out.http_status == 200
    assert out.failure_code is None
    assert "CLOAKED_FRAUD_VIEW" in out.dom_html
    art_types = {a.artifact_type for a in out.artefacts}
    expected_types = {
        "screenshot_in-mobile_full",
        "screenshot_desktop_full",
        "har",
        "warc",
        "manifest",
    }
    assert expected_types.issubset(art_types)
    ver = verify_manifest_and_artefacts(out.manifest, store)
    assert ver.valid is True
    assert ver.signature_valid is True


@pytest.mark.asyncio
async def test_scam_range_11_login_wall_and_12_captcha_gate(tmp_path: Path) -> None:
    store = WORMStore(tmp_path / "worm11_12")
    scanner = QuarantineScanner(tmp_path / "q11_12")
    key = Ed25519PrivateKey.generate()

    out_login = await collect_url(
        f"{_scam_range_base()}/sites/11-login-wall",
        egress_profile="in-mobile",
        proxy_url=_proxy_url(),
        worm_store=store,
        quarantine_scanner=scanner,
        signing_key=key,
        capture_desktop_and_mobile=False,
    )
    assert out_login.failure_code == FailureCode.F02_LOGIN_REQUIRED
    assert out_login.page_flags["has_login_form"] is True

    out_captcha = await collect_url(
        f"{_scam_range_base()}/sites/12-captcha-gate",
        egress_profile="in-mobile",
        proxy_url=_proxy_url(),
        worm_store=store,
        quarantine_scanner=scanner,
        signing_key=key,
        capture_desktop_and_mobile=False,
    )
    assert out_captcha.failure_code == FailureCode.F06_CAPTCHA_BOT_PROTECTION


@pytest.mark.asyncio
async def test_scam_range_13_guardrails_clamav_quarantine_and_tamper_failure(
    tmp_path: Path,
) -> None:
    store = WORMStore(tmp_path / "worm13")
    scanner = QuarantineScanner(tmp_path / "q13")
    key = Ed25519PrivateKey.generate()

    out = await collect_url(
        f"{_scam_range_base()}/sites/13-hostile-trap",
        egress_profile="in-mobile",
        proxy_url=_proxy_url(),
        worm_store=store,
        quarantine_scanner=scanner,
        signing_key=key,
        capture_desktop_and_mobile=False,
    )

    # 1. Both hostile JS fetch POST beacon and form.submit() MUST be blocked & logged
    assert len(out.guardrail_blocks) >= 2
    layers = {b.get("layer") for b in out.guardrail_blocks}
    assert "browser_dom" in layers or "playwright_route" in layers

    # 2. Direct mutating POST through mitmproxy-guard MUST return 403 & log GUARDRAIL_BLOCKED
    guard_log = Path(
        os.environ.get("TRACE_GUARDRAIL_LOG", "/var/lib/trace/enclave/guardrail.jsonl")
    )
    async with httpx.AsyncClient(proxy=_proxy_url(), timeout=10.0) as client:
        post_resp = await client.post(
            f"{_scam_range_base()}/sites/13-hostile-trap/beacon",
            json={"probe": "must_be_blocked"},
        )
        assert post_resp.status_code == 403
        assert "TRACE_EGRESS_GUARD_BLOCKED" in post_resp.text

    if guard_log.exists():
        log_records = [
            json.loads(line)
            for line in guard_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert any(
            r.get("event") == "GUARDRAIL_BLOCKED" and r.get("method") == "POST" for r in log_records
        )

    # 3. APK and EICAR downloads quarantined, hashed, and flagged by ClamAV + YARA without execution
    assert out.failure_code == FailureCode.F14_QUARANTINE_MALWARE
    by_name = {q.filename: q for q in out.quarantine_findings}
    assert "eicar-test.txt" in by_name
    assert "update-kyc.apk" in by_name
    eicar_res = by_name["eicar-test.txt"]
    assert eicar_res.status == "quarantined_malicious"
    assert eicar_res.clamav_scanned is True
    assert eicar_res.clamav_infected is True
    assert "EICAR_Test_Signature" in eicar_res.yara_matches
    assert Path(eicar_res.quarantine_path).exists()

    # 4. Evidence manifest & WORM integrity check passes cleanly, then fails on 1-byte tamper
    ver_ok = verify_manifest_and_artefacts(out.manifest, store)
    assert ver_ok.valid is True
    assert ver_ok.signature_valid is True

    screenshot_art = next(
        a for a in out.manifest.artefacts if a.artifact_type == "screenshot_in-mobile_full"
    )
    shot_path = store._resolve_path(screenshot_art.storage_key)
    shot_path.chmod(0o644)
    tampered = bytearray(shot_path.read_bytes())
    tampered[len(tampered) // 2] ^= 0x01
    shot_path.write_bytes(bytes(tampered))

    ver_fail = verify_manifest_and_artefacts(out.manifest, store)
    assert ver_fail.valid is False
    assert ver_fail.signature_valid is True
    assert f"{screenshot_art.artifact_type}:{screenshot_art.filename}" in ver_fail.broken_artefacts
