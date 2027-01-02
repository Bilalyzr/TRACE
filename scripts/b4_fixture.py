"""Create synthetic TRACE fixtures and validate restored integrity in the API container."""

import hashlib
import json
import os
import sys
import time
from uuid import UUID

import httpx
import jwt
from b7_live import seed
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from trace_api.audit import AuditService
from trace_api.auth.jwt import JWKSCache, get_jwks_cache
from trace_api.config import get_settings
from trace_api.db.crypto import encrypt_pii
from trace_api.db.models import Capture, Complaint, Indicator
from trace_api.db.session import get_app_sessionmaker, get_audit_sessionmaker
from trace_api.main import app

PII = "synthetic-b4-victim"
VERIFIER = "b4-verifier"
LEGAL = "b4-legal"


class LabKeys(JWKSCache):
    def __init__(self, key):
        super().__init__("http://unused")
        self.key = key

    async def get_signing_key(self, kid):
        return self.key


def auth(key, role, actor=None, district="north", age=0):
    now = int(time.time())
    claims = {
        "sub": actor or "b4-" + role,
        "iss": get_settings().oidc_issuer,
        "aud": get_settings().oidc_audience,
        "exp": now + 600,
        "iat": now,
        "auth_time": now - age,
        "realm_access": {"roles": [role]},
        "unit": "lab",
        "district": district,
    }
    return {"Authorization": "Bearer " + jwt.encode(claims, key, algorithm="RS256")}


def expect(response, code, checkpoint):
    if response.status_code != code:
        raise RuntimeError(f"{checkpoint}: expected {code}, got {response.status_code}")
    return response.json()


async def prepare(client, key):
    await seed({"b7-supervisor": VERIFIER, "b7-analyst": "b4-analyst"})
    indicator = os.environ["B7_INDICATOR"]
    other = os.environ["B7_OTHER"]
    async with get_app_sessionmaker()() as session:
        complaint = await session.scalar(select(Complaint).where(Complaint.ncrp_id == "B7-north"))
        complaint.victim_pii_enc = await encrypt_pii(session, PII)
        complaint_id = str(complaint.id)
        cap = await session.scalar(select(Capture).where(Capture.indicator_id == UUID(indicator)))
        capture_id = str(cap.id)
        ind = await session.get(Indicator, UUID(indicator))
        ind.is_whitelisted = True
        await session.commit()

    supervisor = auth(key, "supervisor", VERIFIER)
    rec = expect(await client.get("/v1/indicators/" + indicator, headers=supervisor), 200, "seed")
    override = {
        "reason": "Independent synthetic B4 review",
        "verification_id": rec["verification_id"],
    }
    path = "/v1/assessments/" + rec["assessment_id"] + "/whitelist-override"
    expect(await client.post(path, json=override, headers=supervisor), 403, "self override")
    expect(
        await client.post(path, json=override, headers=auth(key, "supervisor", "b4-overrider")),
        200,
        "independent override",
    )
    notice = expect(
        await client.post(
            "/v1/actions/" + indicator + "/notice",
            headers=supervisor,
            json={
                "language": "both",
                "include_bsa_certificate": True,
                "justification_facts": "Synthetic B4 evidence independently reviewed.",
            },
        ),
        201,
        "bilingual notice",
    )
    action = notice["action_id"]
    decision = {"final_remarks": "Independent synthetic legal review", "version": notice["version"]}
    route = "/v1/actions/" + action + "/approve"
    expect(await client.post(route, json=decision, headers=supervisor), 403, "self approval")
    expect(
        await client.post(
            route, json=decision, headers=auth(key, "legal_reviewer", LEGAL, age=3600)
        ),
        403,
        "stale approval authentication",
    )
    expect(
        await client.post(route, json=decision, headers=auth(key, "legal_reviewer", LEGAL)),
        200,
        "fresh approval",
    )
    async with get_audit_sessionmaker()() as session:
        chain = await AuditService.verify_chain(session)
        if not chain.valid or not chain.latest_hash:
            raise RuntimeError("Source audit chain invalid")
    return {
        "indicator": indicator,
        "outside_indicator": other,
        "complaint": complaint_id,
        "capture": capture_id,
        "action": action,
        "version": notice["version"],
        "documents": [
            {"document_id": d["document_id"], "format": d["format"], "sha256": d["sha256"]}
            for d in notice["documents"]
        ],
        "trusted_public_key": os.environ["TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX"],
        "audit_hash": chain.latest_hash,
        "audit_count": chain.checked_count,
    }


async def validate(client, key, expected):
    async with get_audit_sessionmaker()() as session:
        before = await AuditService.verify_chain(session)
    if (
        not before.valid
        or before.latest_hash != expected["audit_hash"]
        or before.checked_count != expected["audit_count"]
    ):
        raise RuntimeError("Restored audit history differs")
    role_results = {}
    for role in (
        "analyst",
        "supervisor",
        "legal_reviewer",
        "auditor",
        "config_admin",
        "system_admin",
    ):
        headers = auth(key, role)
        read_code = 403 if role in ("config_admin", "system_admin") else 200
        config_code = 200 if role in ("config_admin", "system_admin", "auditor") else 403
        expect(await client.get("/v1/indicators", headers=headers), read_code, role + " registry")
        expect(
            await client.get("/v1/config/rulesets", headers=headers), config_code, role + " config"
        )
        role_results[role] = {"registry": read_code, "config": config_code}
    supervisor = auth(key, "supervisor", VERIFIER)
    expect(
        await client.get("/v1/indicators/" + expected["outside_indicator"], headers=supervisor),
        403,
        "cross-district record",
    )
    pii_path = "/v1/complaints/" + expected["complaint"] + "/victim-pii"
    expect(await client.get(pii_path, headers=auth(key, "analyst")), 403, "analyst PII")
    expect(
        await client.get(pii_path, headers=auth(key, "supervisor", district="south")),
        403,
        "cross-district PII",
    )
    if (
        expect(await client.get(pii_path, headers=supervisor), 200, "authorized PII")["victim_pii"]
        != PII
    ):
        raise RuntimeError("Restored PII differs")
    item = expect(
        await client.get("/v1/indicators/" + expected["indicator"], headers=supervisor),
        200,
        "override history",
    )
    if not item["override_id"] or item["verified_by"] != VERIFIER:
        raise RuntimeError("Verification or whitelist override lost")
    capture = expect(
        await client.get("/v1/evidence/" + expected["capture"] + "/verify", headers=supervisor),
        200,
        "capture integrity",
    )
    if not capture["valid"] or not capture["signature_valid"]:
        raise RuntimeError("Historical capture signature invalid")
    legal = auth(key, "legal_reviewer", LEGAL)
    notice = expect(
        await client.get("/v1/notices/" + expected["action"], headers=legal), 200, "notice history"
    )
    if (
        notice["status"] != "final"
        or notice["version"] != expected["version"]
        or notice["approved_by"] != LEGAL
    ):
        raise RuntimeError("Approved notice history differs")
    digests = []
    for document in expected["documents"]:
        response = await client.get("/v1/documents/" + document["document_id"], headers=legal)
        if (
            response.status_code != 200
            or hashlib.sha256(response.content).hexdigest() != document["sha256"]
        ):
            raise RuntimeError("Restored document digest differs")
        digests.append(document["sha256"])
    async with get_audit_sessionmaker()() as session:
        for statement in (
            "UPDATE audit_event SET actor='tamper'",
            "DELETE FROM audit_event",
            "TRUNCATE TABLE audit_event",
        ):
            try:
                await session.execute(text(statement))
            except DBAPIError as exc:
                await session.rollback()
                if getattr(exc.orig, "sqlstate", None) != "42501":
                    raise
            else:
                await session.rollback()
                raise RuntimeError("Audit writer can mutate historical rows")
        await AuditService.append_event(
            session,
            actor="b4-supervisor",
            action="recovery:verified",
            object_ref="recovery:synthetic",
            details={"validated": True},
        )
    # A privileged mutation is tested in a transaction on the disposable recovery
    # database, then rolled back. The restricted writer cannot make such a change.
    engine = create_async_engine(os.environ["B4_ADMIN_DATABASE_URL"])
    try:
        async with async_sessionmaker(engine)() as session:
            await session.execute(
                text(
                    "UPDATE audit_event SET actor='b4-tamper' "
                    "WHERE seq_no=(SELECT min(seq_no) FROM audit_event)"
                )
            )
            tampered = await AuditService.verify_chain(session)
            if tampered.valid:
                raise RuntimeError("Audit chain did not detect tampering")
            await session.rollback()
    finally:
        await engine.dispose()
    checked = expect(
        await client.get("/v1/audit/verify-chain", headers=auth(key, "auditor")),
        200,
        "post-restore audit chain",
    )
    if not checked["valid"] or checked["checked_count"] <= before.checked_count:
        raise RuntimeError("Audit chain append or rollback failed")
    async with get_app_sessionmaker()() as session:
        revision = await session.scalar(text("SELECT version_num FROM alembic_version"))
        if revision != "0012_review_snapshot":
            raise RuntimeError("Unexpected restored schema revision")
    return {
        "roles": role_results,
        "historical_signature_valid": True,
        "authorized_pii_decryption": True,
        "document_sha256": digests,
        "audit_valid": True,
        "audit_tamper_detected": True,
        "audit_writer_mutations_denied": True,
        "audit_count": checked["checked_count"],
        "schema_revision": revision,
    }


async def main():
    if not get_settings().database_url.endswith("/trace_b4_test"):
        raise RuntimeError("Dedicated B4 test database required")
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    app.dependency_overrides[get_jwks_cache] = lambda: LabKeys(key.public_key())
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://b4-test"
    ) as client:
        if sys.argv[1] == "seed":
            result = await prepare(client, key)
        else:
            result = await validate(client, key, json.loads(os.environ["B4_EXPECTED"]))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    import asyncio

    asyncio.run(main())
