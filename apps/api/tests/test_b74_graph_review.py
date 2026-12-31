"""Scoped, versioned graph review against disposable PostgreSQL and OPA."""

import asyncio
from uuid import UUID, uuid4, uuid5

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select, text
from test_phase6_graph_monitoring_api import _StaticJWKSCache, _token
from trace_api.auth.jwt import get_jwks_cache
from trace_api.db import Edge, Indicator, get_app_sessionmaker
from trace_api.main import app
from trace_worker_core.durable_activities import persist_graph

from trace_domain import RegistryStatus
from trace_graph import IndicatorSignalBundle

pytestmark = pytest.mark.usefixtures("isolated_database")


@pytest.mark.asyncio
async def test_graph_review_scope_revision_refresh_and_suppression() -> None:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(private.public_key())
    unit = "cyber-chennai"
    scope = {"unit": unit, "district": "chennai"}
    ids = [uuid4() for _ in range(5)]
    signals = [
        IndicatorSignalBundle(
            indicator_id=str(i),
            canonical_value=f"https://{i}.invalid",
            favicon_mmh3=123 if n in (0, 1, 2) else None,
            ips=["104.16.10.5"] if n in (0, 3) else [],
            cdn_providers=["cloudflare"] if n in (0, 3) else [],
            evidence_ids=[str(uuid4())],
        )
        for n, i in enumerate(ids)
    ]
    sm = get_app_sessionmaker()
    async with sm.begin() as db:
        for n, bundle in enumerate(signals):
            db.add(
                Indicator(
                    id=ids[n],
                    indicator_type="url",
                    canonical_value=bundle.canonical_value,
                    **(scope if n < 4 else {"unit": "other", "district": "chennai"}),
                )
            )
        await db.flush()
        for n in (1, 2, 3):
            await db.execute(
                text("""INSERT INTO workflow_operation
                (id,logical_key,indicator_id,provenance,signals)
                VALUES (:id,:key,:iid,'manual',CAST(:signals AS jsonb))"""),
                {
                    "id": uuid4(),
                    "key": str(uuid4()),
                    "iid": ids[n],
                    "signals": signals[n].model_dump_json(),
                },
            )
        a, b = sorted((str(ids[0]), str(ids[3])))
        from uuid import UUID

        stale = uuid5(UUID(a), f"{b}:shared_ip")
        db.add(
            Edge(
                id=stale,
                src_indicator_id=UUID(a),
                dst_indicator_id=UUID(b),
                edge_type="shared_ip",
                strength="exact",
                weight=0.9,
                evidence_ref={"ips": ["104.16.10.5"]},
            )
        )
        db.add(
            Edge(
                src_indicator_id=ids[0],
                dst_indicator_id=ids[4],
                edge_type="favicon_mmh3",
                strength="weak",
                weight=0.7,
                evidence_ref={"secret": "outside"},
            )
        )
        await db.flush()
        await persist_graph(
            db,
            (await db.execute(select(Indicator).where(Indicator.id == ids[0]))).scalar_one(),
            signals[0],
        )

    def headers(role: str, unit: str = unit) -> dict[str, str]:
        return {"Authorization": "Bearer " + _token(private, user_id=role, role=role, unit=unit)}

    url = f"/v1/indicators/{ids[0]}/graph"
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as c:
            read = await c.get(url, headers=headers("analyst"))
            assert read.status_code == 200, read.text
            graph = read.json()
            assert graph["suppression"]["suppressed_cdn_ip_edges"] == 1
            assert str(ids[4]) not in read.text and "outside" not in read.text
            assert str(stale) not in read.text
            hs = graph["hypotheses"]
            h = next(
                h
                for h in hs
                if signals[0].canonical_value in (h["src"], h["dst"])
                and signals[1].canonical_value in (h["src"], h["dst"])
            )
            h2 = next(h2 for h2 in hs if h2["id"] != h["id"])
            path = f"/v1/graph/hypotheses/{h['id']}/decision"
            payload = {
                "version": h["version"],
                "decision": "approved",
                "rationale": "Shared favicon reviewed",
            }
            outside = {
                "Authorization": "Bearer "
                + _token(
                    private,
                    user_id="other-supervisor",
                    role="supervisor",
                    unit=unit,
                    district="madurai",
                )
            }
            assert (await c.get(url, headers=outside)).status_code == 403
            assert (await c.post(path, json=payload, headers=outside)).status_code == 404
            assert h["evidence_ref"]["source"] == "kit:favicon_mmh3"
            assert set(h["evidence_ids"]) == set(signals[0].evidence_ids + signals[1].evidence_ids)
            assert (await c.post(path, json=payload, headers=headers("analyst"))).status_code == 403
            assert (
                await c.post(path, json=payload, headers=headers("supervisor", "other"))
            ).status_code == 404
            assert (
                await c.post(
                    path, json={**payload, "version": str(uuid4())}, headers=headers("supervisor")
                )
            ).status_code == 409
            responses = await asyncio.gather(
                *(c.post(path, json=payload, headers=headers("supervisor")) for _ in range(2))
            )
            assert sorted(r.status_code for r in responses) == [200, 409]
            denied = await c.post(
                f"/v1/graph/hypotheses/{h2['id']}/decision",
                json={**payload, "version": h2["version"], "decision": "rejected"},
                headers=headers("supervisor"),
            )
            assert denied.status_code == 200, denied.text
            # New worker session regenerates the graph with the same evidence.
            async with sm.begin() as db:
                await persist_graph(
                    db,
                    (
                        await db.execute(select(Indicator).where(Indicator.id == ids[0]))
                    ).scalar_one(),
                    signals[0],
                )
            reload = (await c.get(url, headers=headers("supervisor"))).json()
            statuses = {h["id"]: h for h in reload["hypotheses"]}
            assert statuses[h["id"]]["status"] == "approved"
            assert statuses[h["id"]]["reviewer"] == "supervisor"
            assert statuses[h2["id"]]["status"] == "rejected"
            assert h2["id"] not in {e["data"]["id"] for e in reload["elements"]["edges"]}
            async with sm.begin() as db:
                await persist_graph(
                    db,
                    (
                        await db.execute(select(Indicator).where(Indicator.id == ids[0]))
                    ).scalar_one(),
                    signals[0].model_copy(update={"evidence_ids": [str(uuid4())]}),
                )
            assert (
                await c.post(path, json=payload, headers=headers("supervisor"))
            ).status_code == 409
            refreshed = (await c.get(url, headers=headers("supervisor"))).json()
            assert (
                next(x for x in refreshed["hypotheses"] if x["id"] == h["id"])["status"]
                == "pending"
            )
            async with sm() as db:
                assert await db.scalar(text("SELECT count(*) FROM graph_review")) >= 2
                assert await db.scalar(select(Edge.id).where(Edge.id == stale)) is None
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_gr01_all_six_registry_statuses_returned() -> None:
    """GR-01: seeding all 6 registry_status values returns each via GET /v1/indicators/{id}."""
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKSCache(private.public_key())
    tok = _token(private, user_id="usr-gr01", role="analyst", unit="cyber-chennai")

    sm = get_app_sessionmaker()
    seeded: list[tuple[UUID, str]] = []
    async with sm.begin() as db:
        for reg_status in RegistryStatus:
            iid = uuid4()
            seeded.append((iid, reg_status.value))
            db.add(
                Indicator(
                    id=iid,
                    indicator_type="url",
                    canonical_value=f"https://gr01-{reg_status.value}-{iid.hex[:6]}.in/",
                    registry_status=reg_status.value,
                    is_whitelisted=(reg_status == RegistryStatus.WHITELISTED_BENIGN),
                    unit="cyber-chennai",
                    district="chennai",
                )
            )
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            for iid, expected_status in seeded:
                resp = await client.get(
                    f"/v1/indicators/{iid}",
                    headers={"Authorization": f"Bearer {tok}"},
                )
                assert resp.status_code == 200
                assert resp.json()["registry_status"] == expected_status
    finally:
        app.dependency_overrides.clear()
        async with sm.begin() as cleanup:
            for iid, _ in seeded:
                row = await cleanup.get(Indicator, iid)
                if row is not None:
                    await cleanup.delete(row)
