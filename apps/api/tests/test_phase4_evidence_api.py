"""Integration tests for Phase 4 Evidence verification, chain-of-custody, and legal hold APIs."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select
from trace_api.auth.jwt import JWKSCache, get_jwks_cache
from trace_api.db import Artifact, AuditEvent, Capture, Indicator, get_app_sessionmaker
from trace_api.main import app
from trace_api.routes.evidence import capture_index

from trace_evidence import EvidenceArtifactEntry, WORMStore, build_and_sign_manifest

pytestmark = pytest.mark.usefixtures("isolated_database")


class _StaticJWKSCache(JWKSCache):
    def __init__(self, public_key: Any) -> None:
        super().__init__("http://unused")
        self._key = public_key

    async def get_signing_key(self, kid: str | None) -> Any:
        return self._key


def _token(priv: Any, *, user_id: str, role: str, unit: str = "cyber-chennai") -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "sub": user_id,
            "preferred_username": user_id,
            "iss": "http://keycloak:8080/realms/trace",
            "aud": "trace-api",
            "exp": now + 600,
            "iat": now,
            "auth_time": now - 10,
            "realm_access": {"roles": [role]},
            "unit": unit,
            "district": "chennai",
        },
        priv,
        algorithm="RS256",
        headers={"kid": "test-kid-p4"},
    )


@pytest.mark.asyncio
async def test_evidence_verify_chain_of_custody_legal_hold_and_tamper_detection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(rsa_priv.public_key())

    analyst_tok = _token(rsa_priv, user_id="usr-anl-p4", role="analyst")
    sup_tok = _token(rsa_priv, user_id="usr-sup-p4", role="supervisor")
    cfg_tok = _token(rsa_priv, user_id="usr-cfg-p4", role="config_admin")

    store = WORMStore()
    ed_priv = Ed25519PrivateKey.generate()
    monkeypatch.setenv(
        "TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX", ed_priv.public_key().public_bytes_raw().hex()
    )
    png_bytes = b"\x89PNG\r\n\x1a\nPHASE4_EVIDENCE_API_TEST_SHOT"
    stored_png = store.write_bytes(png_bytes, namespace="evidence", ext="png")

    capture_id = uuid4()
    job_id = uuid4()
    manifest = build_and_sign_manifest(
        capture_id=capture_id,
        job_id=job_id,
        target_url="http://scam-range:8099/sites/10-cloaked",
        final_url="http://scam-range:8099/sites/10-cloaked",
        artefacts=[
            EvidenceArtifactEntry(
                artifact_type="screenshot_in_mobile_full",
                filename="in-mobile_full.png",
                sha256=stored_png.sha256,
                size_bytes=stored_png.size_bytes,
                storage_key=stored_png.storage_key,
            )
        ],
        private_key=ed_priv,
    )
    stored_manifest = store.write_bytes(
        manifest.model_dump_json(indent=2).encode("utf-8"), namespace="evidence", ext="json"
    )

    app_sm = get_app_sessionmaker()
    async with app_sm() as sess:
        ind = Indicator(
            id=uuid4(),
            indicator_type="url",
            canonical_value=f"http://scam-range:8099/sites/10-cloaked?t={capture_id}",
            unit="cyber-chennai",
            district="chennai",
        )
        cap = Capture(
            id=capture_id,
            indicator_id=ind.id,
            job_id=job_id,
            target_url="http://scam-range:8099/sites/10-cloaked",
            http_status=200,
            final_url="http://scam-range:8099/sites/10-cloaked",
        )
        art_shot = Artifact(
            id=uuid4(),
            capture_id=capture_id,
            artifact_type="screenshot_in_mobile_full",
            sha256=stored_png.sha256,
            storage_uri=stored_png.storage_uri,
            size_bytes=stored_png.size_bytes,
            quarantine_status="clean",
        )
        art_manifest = Artifact(
            id=uuid4(),
            capture_id=capture_id,
            artifact_type="manifest",
            sha256=stored_manifest.sha256,
            storage_uri=stored_manifest.storage_uri,
            size_bytes=stored_manifest.size_bytes,
            ed25519_sig_hex=manifest.signature_hex,
            quarantine_status="clean",
        )
        sess.add(ind)
        await sess.flush()
        sess.add(cap)
        await sess.flush()
        sess.add_all([art_shot, art_manifest])
        await sess.commit()

    async with app_sm() as integrity_session:
        capture = await integrity_session.get(Capture, capture_id)
        assert capture
        assert (await capture_index(integrity_session, capture))["capture_id"] == str(capture_id)

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. config_admin cannot read evidence (OPA denial)
            r_cfg = await client.get(
                f"/v1/evidence/{capture_id}/verify",
                headers={"Authorization": f"Bearer {cfg_tok}"},
            )
            assert r_cfg.status_code == 403

            # 2. Analyst verifies capture manifest & hashes
            r_ver = await client.get(
                f"/v1/evidence/{capture_id}/verify",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_ver.status_code == 200
            assert r_ver.json()["valid"] is True
            assert r_ver.json()["signature_valid"] is True

            headers = {"Authorization": f"Bearer {analyst_tok}"}
            outside = {
                "Authorization": "Bearer "
                + _token(rsa_priv, user_id="other", role="analyst", unit="other")
            }
            index = await client.get(f"/v1/evidence/{capture_id}/manifest", headers=headers)
            assert index.status_code == 200, index.text
            assert index.json()["profiles"] == ["mobile"]
            assert "storage_uri" not in index.text and "storage_key" not in index.text
            timeline = await client.get(f"/v1/indicators/{ind.id}/timeline", headers=headers)
            entry = next(e for e in timeline.json()["events"] if e["kind"] == "capture")
            assert entry["capture_id"] == str(capture_id) and entry["profiles"] == ["mobile"]
            assert (
                await client.get(f"/v1/evidence/{capture_id}/manifest", headers=outside)
            ).status_code == 403
            assert (
                await client.get(
                    f"/v1/evidence/{capture_id}/artefacts/{stored_png.sha256}", headers=outside
                )
            ).status_code == 403
            async with app_sm.begin() as change:
                shot = await change.get(Artifact, art_shot.id)
                assert shot
                shot.quarantine_status = "quarantined"
            assert (
                await client.get(
                    f"/v1/evidence/{capture_id}/artefacts/{stored_png.sha256}", headers=headers
                )
            ).status_code == 404
            async with app_sm.begin() as change:
                shot = await change.get(Artifact, art_shot.id)
                assert shot
                shot.quarantine_status = "clean"
            wrong = manifest.model_copy(update={"signature_hex": "0" * 128})
            broken = store.write_bytes(
                wrong.model_dump_json().encode(), namespace="evidence", ext="json"
            )
            async with app_sm.begin() as change:
                saved = await change.get(Artifact, art_manifest.id)
                assert saved
                saved.storage_uri = broken.storage_uri
                saved.sha256 = broken.sha256
                saved.size_bytes = broken.size_bytes
                saved.ed25519_sig_hex = wrong.signature_hex
            bad = await client.get(f"/v1/evidence/{capture_id}/verify", headers=headers)
            assert not bad.json()["valid"] and not bad.json()["signature_valid"]
            async with app_sm.begin() as change:
                saved = await change.get(Artifact, art_manifest.id)
                assert saved
                saved.storage_uri = stored_manifest.storage_uri
                saved.sha256 = stored_manifest.sha256
                saved.size_bytes = stored_manifest.size_bytes
                saved.ed25519_sig_hex = manifest.signature_hex
            # 3. Analyst reads artefact -> returns exact bytes & logs chain-of-custody audit event
            r_art = await client.get(
                f"/v1/evidence/{capture_id}/artefacts/{stored_png.sha256}",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_art.status_code == 200
            assert r_art.content == png_bytes

            # 4. Legal hold requires supervisor role (analyst denied, supervisor allowed)
            r_hold_den = await client.post(
                f"/v1/evidence/{capture_id}/legal-hold",
                json={"legal_hold": True, "retention_days": 1095},
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_hold_den.status_code == 403

            r_hold_ok = await client.post(
                f"/v1/evidence/{capture_id}/legal-hold",
                json={"legal_hold": True, "retention_days": 1095},
                headers={"Authorization": f"Bearer {sup_tok}"},
            )
            assert r_hold_ok.status_code == 200
            assert r_hold_ok.json()["legal_hold"] is True

            # 5. Tamper 1 byte of screenshot -> verify returns valid=False, artefact returns 409
            shot_path = store._resolve_path(stored_png.storage_uri)
            shot_path.chmod(0o644)
            mutated = bytearray(shot_path.read_bytes())
            mutated[-1] ^= 0xFF
            shot_path.write_bytes(bytes(mutated))

            r_ver_fail = await client.get(
                f"/v1/evidence/{capture_id}/verify",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_ver_fail.status_code == 200
            assert r_ver_fail.json()["valid"] is False
            assert r_ver_fail.json()["broken_artefacts"] == ["screenshot_in_mobile_full"]

            r_art_fail = await client.get(
                f"/v1/evidence/{capture_id}/artefacts/{stored_png.sha256}",
                headers={"Authorization": f"Bearer {analyst_tok}"},
            )
            assert r_art_fail.status_code == 409

        # Confirm chain-of-custody audit events recorded
        async with app_sm() as sess:
            actions = list(
                (
                    await sess.execute(
                        select(AuditEvent.action).where(
                            AuditEvent.object_ref.in_(
                                [f"capture:{capture_id}", f"artifact:{art_shot.id}"]
                            )
                        )
                    )
                ).scalars()
            )
            assert "evidence:verify" in actions
            assert "evidence:read" in actions
            assert "evidence:legal_hold" in actions
    finally:
        app.dependency_overrides.clear()
        shot_path = store._resolve_path(stored_png.storage_uri)
        if shot_path.exists():
            shot_path.chmod(0o644)
            shot_path.unlink(missing_ok=True)
        Path(f"{shot_path}.meta.json").unlink(missing_ok=True)
        man_path = store._resolve_path(stored_manifest.storage_uri)
        if man_path.exists():
            man_path.chmod(0o644)
            man_path.unlink(missing_ok=True)
        Path(f"{man_path}.meta.json").unlink(missing_ok=True)
