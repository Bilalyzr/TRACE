"""Capture identity and integrity checks using actual signed local WORM objects."""

import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy.ext.asyncio import AsyncSession
from trace_api.auth.jwt import get_current_user
from trace_api.auth.opa import OPAClient, get_opa_client
from trace_api.db.models import Artifact, Capture, Document
from trace_api.db.session import get_db_session
from trace_api.main import app
from trace_api.routes.evidence import CaptureIntegrityError, capture_index
from trace_worker_enclave.collector import classify_failure

from trace_domain import FailureCode, UserPrincipal, UserRole
from trace_evidence import EvidenceArtifactEntry, WORMStore, build_and_sign_manifest


@pytest.mark.asyncio
async def test_signed_capture_index_and_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRACE_EVIDENCE_BACKEND", "local")
    monkeypatch.setenv("TRACE_EVIDENCE_DIR", str(tmp_path))
    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv(
        "TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX", key.public_key().public_bytes_raw().hex()
    )
    store = WORMStore()
    url = "https://synthetic.invalid"
    capture = Capture(
        id=uuid4(), job_id=uuid4(), indicator_id=uuid4(), target_url=url, final_url=url
    )
    entries = []
    rows = []
    for profile in ("desktop", "in-mobile"):
        data = store.write_bytes(profile.encode(), ext="png")
        kind = f"screenshot_{profile}_full"
        entries.append(
            EvidenceArtifactEntry(
                artifact_type=kind,
                filename=profile + ".png",
                storage_key=data.storage_key,
                sha256=data.sha256,
                size_bytes=data.size_bytes,
            )
        )
        rows.append(
            Artifact(
                id=uuid4(),
                capture_id=capture.id,
                artifact_type=kind,
                storage_uri=data.storage_uri,
                sha256=data.sha256,
                size_bytes=data.size_bytes,
                quarantine_status="clean",
            )
        )
    signed = build_and_sign_manifest(
        capture_id=capture.id,
        job_id=capture.job_id,
        target_url=url,
        final_url=url,
        artefacts=entries,
        private_key=key,
    )
    manifest = store.write_bytes(signed.model_dump_json().encode(), ext="json")
    man = Artifact(
        id=uuid4(),
        capture_id=capture.id,
        artifact_type="manifest",
        storage_uri=manifest.storage_uri,
        sha256=manifest.sha256,
        size_bytes=manifest.size_bytes,
        quarantine_status="clean",
        ed25519_sig_hex=signed.signature_hex,
    )
    rows.append(man)
    session = AsyncMock(spec=AsyncSession)
    session.scalars.return_value = rows
    receipt = MagicMock()
    receipt.mappings.return_value.first.return_value = None
    session.execute.return_value = receipt
    snap = await capture_index(session, capture)
    assert snap["profiles"] == ["desktop", "mobile"]
    assert snap["manifest_sha256"] == manifest.sha256
    assert {a["sha256"] for a in snap["artifacts"]} == {a.sha256 for a in rows}
    assert all("storage_uri" not in a and "storage_key" not in a for a in snap["artifacts"])
    rows[0].quarantine_status = "quarantined"
    assert not (await capture_index(session, capture))["artifacts"][0]["downloadable"]
    rows[0].quarantine_status = "clean"
    # Even a correctly signed manifest cannot refer to another capture.
    capture.job_id = uuid4()
    with pytest.raises(ValueError, match="identity"):
        await capture_index(session, capture)
    capture.job_id = signed.job_id
    bad = signed.model_copy(update={"signature_hex": "0" * 128})
    other = store.write_bytes(bad.model_dump_json().encode(), ext="json")
    man.storage_uri, man.sha256, man.size_bytes = other.storage_uri, other.sha256, other.size_bytes
    man.ed25519_sig_hex = bad.signature_hex
    with pytest.raises(CaptureIntegrityError):
        await capture_index(session, capture)
    man.storage_uri, man.sha256, man.size_bytes = (
        manifest.storage_uri,
        manifest.sha256,
        manifest.size_bytes,
    )
    man.ed25519_sig_hex = signed.signature_hex
    path = store._resolve_path(rows[0].storage_uri)
    path.chmod(0o644)
    path.write_bytes(b"changed")
    with pytest.raises(CaptureIntegrityError):
        await capture_index(session, capture)
    for p in tmp_path.rglob("*"):
        if p.is_file():
            p.chmod(0o644)


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        (
            {"http_status": None, "html": "", "error_text": "ERR_NAME_NOT_RESOLVED"},
            FailureCode.F03_DNS_NXDOMAIN,
        ),
        (
            {"http_status": None, "html": "", "error_text": "Navigation timeout"},
            FailureCode.F04_TIMEOUT,
        ),
        (
            {"http_status": None, "html": "", "error_text": "ERR_SSL_PROTOCOL_ERROR"},
            FailureCode.F05_TLS_ERROR,
        ),
        (
            {"http_status": None, "html": "", "error_text": "too many redirects"},
            FailureCode.F11_REDIRECT_LOOP,
        ),
        (
            {"http_status": None, "html": "", "error_text": "guardrail blocked"},
            FailureCode.F13_EGRESS_GUARD_BLOCKED,
        ),
        (
            {"http_status": None, "html": "", "error_text": "connection refused"},
            FailureCode.F01_UNAVAILABLE,
        ),
        (
            {
                "http_status": 200,
                "html": "<div class='g-recaptcha'>Verify</div>",
                "error_text": None,
            },
            FailureCode.F06_CAPTCHA_BOT_PROTECTION,
        ),
        (
            {"http_status": 401, "html": "Login required", "error_text": None},
            FailureCode.F02_LOGIN_REQUIRED,
        ),
        (
            {"http_status": 451, "html": "Unavailable for legal reasons", "error_text": None},
            FailureCode.F07_GEO_BLOCKED,
        ),
        (
            {"http_status": 503, "html": "Bad Gateway", "error_text": None},
            FailureCode.F09_HTTP_5XX_SERVER_ERROR,
        ),
    ],
)
def test_ca02_failure_codes_mapped(kwargs: dict[str, object], expected: FailureCode) -> None:
    """CA-02: all 10 failure conditions map to expected FailureCode / Capture record."""
    code = classify_failure(url="https://ca02.example.invalid", **kwargs)  # type: ignore[arg-type]
    assert code == expected
    cap = Capture(
        id=uuid4(),
        job_id=uuid4(),
        indicator_id=uuid4(),
        target_url="https://ca02.example.invalid",
        failure_code=code.value,
    )
    assert cap.failure_code == expected.value


@pytest.mark.asyncio
async def test_ca03_unauthorized_document_download_returns_403() -> None:
    """CA-03: unauthorized user receives HTTP 403 on GET /v1/documents/{id}."""

    class _DenyDocOPA(OPAClient):
        async def check_allow(self, **kwargs: object) -> bool:
            return False

    doc_id = uuid4()
    doc_row = Document(
        id=doc_id,
        action_id=uuid4(),
        format="pdf_en",
        sha256="a" * 64,
        storage_uri="worm://evidence/aa/doc.pdf",
        generated_by="usr-sup",
    )
    mock_result = MagicMock()
    mock_result.first.return_value = (doc_row, "cyber-chennai", "chennai")
    mock_session = AsyncMock(spec=AsyncSession)
    mock_session.execute.return_value = mock_result

    app.dependency_overrides[get_db_session] = lambda: mock_session
    app.dependency_overrides[get_opa_client] = lambda: _DenyDocOPA("http://127.0.0.1:9")
    app.dependency_overrides[get_current_user] = lambda: UserPrincipal(
        user_id="usr-unauth-ca03",
        username="cfg",
        roles=(UserRole.CONFIG_ADMIN,),
        unit="cyber-chennai",
        district="chennai",
        auth_time=int(time.time()),
    )
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get(f"/v1/documents/{doc_id}")
        assert resp.status_code == 403
    finally:
        app.dependency_overrides.clear()
