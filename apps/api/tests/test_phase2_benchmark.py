"""Phase 2 Verification Gate: 10,000-row NCRP XLSX benchmark, idempotency, and lookalikes."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import text
from trace_api.auth.jwt import JWKSCache, get_jwks_cache
from trace_api.db import get_app_sessionmaker
from trace_api.main import app
from trace_api.services import seed_curated_whitelists

pytestmark = pytest.mark.usefixtures("isolated_database")


def test_static_allowlist_refreshes_without_sharing_mutations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from trace_api.services.ingest_service import _load_static_whitelist

    monkeypatch.chdir(tmp_path)
    config = tmp_path / "config/whitelists/trusted_domains.yaml"
    config.parent.mkdir(parents=True)
    config.write_text("trusted_domains: [one.test]")
    _, first = _load_static_whitelist()
    first.clear()
    assert _load_static_whitelist()[1] == {"one.test"}
    config.write_text("trusted_domains: [two.test]")
    assert _load_static_whitelist()[1] == {"two.test"}


class _StaticJWKSCache(JWKSCache):
    def __init__(self, public_key: Any) -> None:
        super().__init__("http://unused")
        self._key = public_key

    async def get_signing_key(self, kid: str | None) -> Any:
        return self._key


@pytest.mark.asyncio
async def test_10k_ncrp_ingest_benchmark_idempotency_and_lookalikes(tmp_path: Path) -> None:
    from eval.generate_synthetic_ncrp_10k import generate_synthetic_ncrp_10k

    xlsx_path = generate_synthetic_ncrp_10k(tmp_path / "synthetic_ncrp_10k.xlsx", rows=10_000)
    xlsx_bytes = xlsx_path.read_bytes()

    app_sm = get_app_sessionmaker()
    async with app_sm() as admin_sess:
        await admin_sess.execute(
            text(
                "TRUNCATE TABLE mention, complaint, ingest_batch, "
                "indicator, whitelist_entry CASCADE"
            )
        )
        await admin_sess.execute(
            text("DELETE FROM config_version WHERE config_type = 'mapping_profile_confirmed'")
        )
        await admin_sess.commit()
        await seed_curated_whitelists(admin_sess, actor="test-init")

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    analyst_token = jwt.encode(
        {
            "sub": "usr-ana-1",
            "preferred_username": "analyst.tn",
            "iss": "http://keycloak:8080/realms/trace",
            "exp": now + 600,
            "iat": now,
            "auth_time": now,
            "realm_access": {"roles": ["analyst"]},
            "unit": "hq",
            "district": "statewide",
        },
        priv,
        algorithm="RS256",
        headers={"kid": "test-kid"},
    )
    supervisor_token = jwt.encode(
        {
            "sub": "usr-sup-1",
            "preferred_username": "supervisor.tn",
            "iss": "http://keycloak:8080/realms/trace",
            "exp": now + 600,
            "iat": now,
            "auth_time": now,
            "realm_access": {"roles": ["supervisor"]},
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
            transport=httpx.ASGITransport(app=app), base_url="http://test", timeout=180.0
        ) as client:
            # First upload without confirm_schema -> awaiting_schema_confirmation (ING-3)
            unconfirmed = await client.post(
                "/v1/ingest/batches",
                headers={"Authorization": f"Bearer {analyst_token}"},
                files={
                    "file": (
                        "synthetic_ncrp_10k.xlsx",
                        xlsx_bytes,
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    )
                },
                data={"confirm_schema": "false"},
            )
            assert unconfirmed.status_code == 200
            assert unconfirmed.json()["requires_schema_confirmation"] is True

            # Confirmed 10,000-row upload: must finish in < 120 seconds!
            t0 = time.perf_counter()
            resp = await client.post(
                "/v1/ingest/batches",
                headers={"Authorization": f"Bearer {analyst_token}"},
                files={
                    "file": (
                        "synthetic_ncrp_10k.xlsx",
                        xlsx_bytes,
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    )
                },
                data={"confirm_schema": "true"},
            )
            elapsed = time.perf_counter() - t0
            print(f"B6 confirmed XLSX upload seconds={elapsed:.3f}", flush=True)
            assert resp.status_code == 200
            body = resp.json()
            assert body["status"] == "completed"
            assert body["total_rows"] == 10_000
            assert body["rejected_count"] == 50
            assert body["accepted_count"] == 9_900
            assert body["duplicate_count"] == 50
            assert elapsed < 120.0, f"10k ingestion took {elapsed:.2f}s (> 120s budget)"

            # Rejection report must list malformed rows (ING-5)
            rej = await client.get(
                f"/v1/ingest/batches/{body['batch_id']}/rejections",
                headers={"Authorization": f"Bearer {analyst_token}"},
            )
            assert rej.status_code == 200
            assert "NCRP-2026-00200" in rej.text

            # Re-uploading exact same file must create 0 duplicates (ING-6)
            reupload = await client.post(
                "/v1/ingest/batches",
                headers={"Authorization": f"Bearer {analyst_token}"},
                files={
                    "file": (
                        "synthetic_ncrp_10k.xlsx",
                        xlsx_bytes,
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    )
                },
                data={"confirm_schema": "true"},
            )
            assert reupload.status_code == 200
            re_body = reupload.json()
            assert re_body["accepted_count"] == 0
            assert re_body["duplicate_count"] == 9_950

            # Whitelist mutation denied for analyst, allowed for supervisor (REG-6)
            deny_wl = await client.post(
                "/v1/whitelists/mutate",
                headers={"Authorization": f"Bearer {analyst_token}"},
                json={"domain": "benign-partner.in", "active": True, "category": "partner"},
            )
            assert deny_wl.status_code == 403

            allow_wl = await client.post(
                "/v1/whitelists/mutate",
                headers={"Authorization": f"Bearer {supervisor_token}"},
                json={"domain": "benign-partner.in", "active": True, "category": "partner"},
            )
            assert allow_wl.status_code == 200

            # Lookalike + pg_trgm fuzzy lookup against ingested domains (LKA-5)
            lka = await client.post(
                "/v1/lookalikes/check",
                headers={"Authorization": f"Bearer {analyst_token}"},
                json={"domain": "sbi-kyc-update1.xyz"},
            )
            assert lka.status_code == 200
            lka_body = lka.json()
            assert len(lka_body["registry_fuzzy_matches"]) > 0
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_up02_reupload_and_rejection_report() -> None:
    """UP-02: re-upload yields accepted_count=0 and malformed row appears in rejection report."""
    app_sm = get_app_sessionmaker()
    async with app_sm() as admin_sess:
        await admin_sess.execute(
            text("DELETE FROM config_version WHERE config_type = 'mapping_profile_confirmed'")
        )
        await admin_sess.commit()

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    analyst_token = jwt.encode(
        {
            "sub": "usr-ana-up02",
            "preferred_username": "analyst.up02",
            "iss": "http://keycloak:8080/realms/trace",
            "exp": now + 600,
            "iat": now,
            "auth_time": now,
            "realm_access": {"roles": ["analyst"]},
            "unit": "hq",
            "district": "statewide",
        },
        priv,
        algorithm="RS256",
        headers={"kid": "test-kid-up02"},
    )
    csv_bytes = (
        b"Complaint ID,Crime Additional Information,Suspect Details,District,Amount\n"
        b"UP02-VALID-001,Paid Rs 5000 on https://up02-scam.in,https://up02-scam.in,Chennai,5000\n"
        b"UP02-BAD-002,,https://up02-bad.in,Chennai,100\n"
    )

    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(priv.public_key())
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            first = await client.post(
                "/v1/ingest/batches",
                headers={"Authorization": f"Bearer {analyst_token}"},
                files={"file": ("up02_batch.csv", csv_bytes, "text/csv")},
                data={"confirm_schema": "true"},
            )
            assert first.status_code == 200
            b1 = first.json()
            assert b1["accepted_count"] == 1
            assert b1["rejected_count"] == 1

            rej = await client.get(
                f"/v1/ingest/batches/{b1['batch_id']}/rejections",
                headers={"Authorization": f"Bearer {analyst_token}"},
            )
            assert rej.status_code == 200
            assert "UP02-BAD-002" in rej.text or "Missing required" in rej.text

            second = await client.post(
                "/v1/ingest/batches",
                headers={"Authorization": f"Bearer {analyst_token}"},
                files={"file": ("up02_batch.csv", csv_bytes, "text/csv")},
                data={"confirm_schema": "true"},
            )
            assert second.status_code == 200
            assert second.json()["accepted_count"] == 0
    finally:
        app.dependency_overrides.clear()
