"""Integration verification gate for Phase 1: DB roles, pgcrypto, OPA, and audit hash chain."""

from __future__ import annotations

import time
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from trace_api.audit import AuditService, build_daily_anchor_report
from trace_api.auth.jwt import JWKSCache, get_jwks_cache
from trace_api.db import decrypt_pii, encrypt_pii, get_app_sessionmaker, get_audit_sessionmaker
from trace_api.main import app

pytestmark = pytest.mark.usefixtures("isolated_database")


class _StaticJWKSCache(JWKSCache):
    def __init__(self, public_key: Any) -> None:
        super().__init__("http://unused")
        self._key = public_key

    async def get_signing_key(self, kid: str | None) -> Any:
        return self._key


@pytest.mark.asyncio
async def test_audit_chain_permissions_tamper_detection_and_pgcrypto() -> None:
    app_sm = get_app_sessionmaker()
    audit_sm = get_audit_sessionmaker()

    # Reset audit_event as superuser so seq_no starts cleanly for deterministic verification
    async with app_sm() as admin_sess:
        await admin_sess.execute(text("TRUNCATE TABLE audit_event RESTART IDENTITY"))
        await admin_sess.commit()

        # Verify pgcrypto column-level encryption roundtrip (EXT-7)
        secret_phone = "+919876543210"
        cipher = await encrypt_pii(admin_sess, secret_phone, key="test-pii-key-32-bytes")
        assert secret_phone.encode("utf-8") not in cipher
        plain = await decrypt_pii(admin_sess, cipher, key="test-pii-key-32-bytes")
        assert plain == secret_phone

    # 1. Insert 10 audit events via dedicated trace_audit_writer role
    inserted = []
    for i in range(1, 11):
        async with audit_sm() as audit_sess:
            rec = await AuditService.append_event(
                audit_sess,
                actor=f"usr-analyst-{i % 3}",
                action="indicator:extract",
                object_ref=f"indicator:synth-{i}",
                details={"index": i},
                model_version="qwen3-8b-instruct",
                prompt_template_hash="a" * 64,
                ruleset_version="2026.12.1",
            )
            inserted.append(rec)
    assert len(inserted) == 10

    # Prepare RS256 JWT for auditor to call live OPA-protected API routes
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    auditor_token = jwt.encode(
        {
            "sub": "usr-auditor-1",
            "preferred_username": "auditor.tn",
            "iss": "http://keycloak:8080/realms/trace",
            "exp": now + 300,
            "iat": now,
            "auth_time": now,
            "realm_access": {"roles": ["auditor"]},
            "unit": "hq",
            "district": "statewide",
        },
        priv,
        algorithm="RS256",
        headers={"kid": "test-kid"},
    )
    cfg_admin_token = jwt.encode(
        {
            "sub": "usr-cfg-1",
            "preferred_username": "cfg.admin",
            "iss": "http://keycloak:8080/realms/trace",
            "exp": now + 300,
            "iat": now,
            "auth_time": now,
            "realm_access": {"roles": ["config_admin"]},
            "unit": "hq",
            "district": "statewide",
        },
        priv,
        algorithm="RS256",
        headers={"kid": "test-kid"},
    )

    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(priv.public_key())
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Live OPA must deny config_admin from accessing case content
            deny_resp = await client.get(
                "/v1/cases/hq/statewide",
                headers={"Authorization": f"Bearer {cfg_admin_token}"},
            )
            assert deny_resp.status_code == 403

            # 2. Verify chain passes via GET /v1/audit/verify-chain
            verify_ok = await client.get(
                "/v1/audit/verify-chain",
                headers={"Authorization": f"Bearer {auditor_token}"},
            )
            assert verify_ok.status_code == 200
            body = verify_ok.json()
            assert body["valid"] is True
            assert body["checked_count"] == 10

            # Verify GET /v1/audit returns events and daily anchor signature is valid
            list_resp = await client.get(
                "/v1/audit?limit=10",
                headers={"Authorization": f"Bearer {auditor_token}"},
            )
            assert list_resp.status_code == 200
            assert len(list_resp.json()) == 10

            async with app_sm() as admin_sess:
                anchor = await build_daily_anchor_report(admin_sess)
                assert anchor.event_count == 10
                pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(anchor.public_key_hex))
                msg = f"{anchor.anchor_date}|{anchor.event_count}|{anchor.root_hash}".encode()
                pub.verify(bytes.fromhex(anchor.signature_hex), msg)

            # 3. UPDATE & DELETE via trace_audit_writer must fail with DB permission error
            async with audit_sm() as audit_sess:
                with pytest.raises(DBAPIError, match="permission denied"):
                    await audit_sess.execute(
                        text("UPDATE audit_event SET action = 'tampered' WHERE seq_no = 5")
                    )
                await audit_sess.rollback()

                with pytest.raises(DBAPIError, match="permission denied"):
                    await audit_sess.execute(text("DELETE FROM audit_event WHERE seq_no = 5"))
                await audit_sess.rollback()

            # 4. Tamper row seq_no=5 as superuser
            target_seq = inserted[4].seq_no
            target_id = str(inserted[4].id)
            async with app_sm() as admin_sess:
                await admin_sess.execute(
                    text("UPDATE audit_event SET action = 'tampered_by_rogue' WHERE seq_no = :seq"),
                    {"seq": target_seq},
                )
                await admin_sess.commit()

            # 5. GET /v1/audit/verify-chain must detect and pinpoint the exact broken link
            verify_broken = await client.get(
                "/v1/audit/verify-chain",
                headers={"Authorization": f"Bearer {auditor_token}"},
            )
            assert verify_broken.status_code == 200
            broken = verify_broken.json()
            assert broken["valid"] is False
            assert broken["first_broken_seq"] == target_seq
            assert broken["first_broken_id"] == target_id
    finally:
        app.dependency_overrides.clear()
        async with app_sm() as cleanup:
            await cleanup.execute(text("TRUNCATE TABLE audit_event RESTART IDENTITY"))
            await cleanup.commit()
