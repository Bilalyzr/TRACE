"""Indicator Registry seed importer, Whitelist Manager, and pg_trgm Lookalike queries."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import func, or_, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from trace_worker_core.cli import parse_legacy_seed_rows

from trace_api.audit import AuditService
from trace_api.db.models import Alert, Complaint, Indicator, Mention, WhitelistEntry
from trace_api.services.ingest_service import (
    _load_effective_whitelist,
    _load_static_whitelist,
    is_domain_whitelisted,
)
from trace_domain import IndicatorType, RegistryStatus
from trace_extract import LookalikeEngine, canonicalize_indicator


async def seed_registry_from_bytes(
    session: AsyncSession,
    *,
    raw_bytes: bytes,
    filename: str,
    actor: str,
    unit: str = "hq",
    district: str = "statewide",
    audit_session: AsyncSession | None = None,
) -> dict[str, int]:
    """Import legacy CCW CSV/XLSX indicator seed lists into indicator registry (REG-5)."""
    import tempfile

    suffix = f".{filename.rsplit('.', 1)[-1]}" if "." in filename else ".csv"
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=True) as tmp:
        tmp.write(raw_bytes)
        tmp.flush()
        records = parse_legacy_seed_rows(Path(tmp.name))

    if not records:
        return {"imported": 0}

    suffixes, wl_domains = await _load_effective_whitelist(session)
    deduped: dict[tuple[str, str], dict[str, Any]] = {}
    for rec in records:
        key = (rec["indicator_type"], rec["canonical_value"])
        wl = (
            is_domain_whitelisted(rec["canonical_value"], suffixes=suffixes, domains=wl_domains)
            if rec["indicator_type"] in (IndicatorType.DOMAIN.value, IndicatorType.URL.value)
            else False
        )
        deduped[key] = {
            "id": uuid4(),
            "indicator_type": rec["indicator_type"],
            "canonical_value": rec["canonical_value"],
            "registry_status": RegistryStatus.WHITELISTED_BENIGN.value
            if wl
            else rec["registry_status"],
            "is_whitelisted": wl,
            "admiralty_grade": rec["admiralty_grade"],
            "unit": unit,
            "district": district,
            "complaint_count": 1,
        }

    vals = list(deduped.values())
    is_global = (unit, district) == ("hq", "statewide")
    where_clause = (
        None if is_global else ((Indicator.unit == unit) & (Indicator.district == district))
    )
    for i in range(0, len(vals), 1000):
        chunk = vals[i : i + 1000]
        ins = pg_insert(Indicator).values(chunk)
        stmt = ins.on_conflict_do_update(
            index_elements=["indicator_type", "canonical_value"],
            set_={
                "registry_status": ins.excluded.registry_status,
                "is_whitelisted": ins.excluded.is_whitelisted,
                "admiralty_grade": ins.excluded.admiralty_grade,
                "last_seen_at": func.now(),
            },
            where=where_clause,
        )
        await session.execute(stmt)
    await session.commit()

    if audit_session is not None:
        await AuditService.append_event(
            audit_session,
            actor=actor,
            action="registry:seed",
            object_ref=f"seed:{filename}",
            details={"imported": len(vals)},
        )
    return {"imported": len(vals)}


async def seed_curated_whitelists(session: AsyncSession, *, actor: str = "system") -> int:
    """Seed whitelist_entry from config/whitelists/trusted_domains.yaml (REG-6)."""
    _, domains = _load_static_whitelist()
    rows = [
        {
            "id": uuid4(),
            "domain": d,
            "category": "curated_institutional",
            "source": "trusted_domains.yaml",
            "approved_by": actor,
            "active": True,
        }
        for d in sorted(domains)
    ]
    if not rows:
        return 0
    stmt = pg_insert(WhitelistEntry).values(rows).on_conflict_do_nothing(index_elements=["domain"])
    res = await session.execute(stmt)
    await session.commit()
    return int(getattr(res, "rowcount", 0) or 0)


async def mutate_whitelist(
    session: AsyncSession,
    *,
    domain: str,
    active: bool,
    category: str,
    approved_by_supervisor: str,
    audit_session: AsyncSession | None = None,
) -> WhitelistEntry:
    """Add, activate, or deactivate a whitelist domain (supervisor approval required, REG-6)."""
    canon = canonicalize_indicator(IndicatorType.DOMAIN, domain)
    if canon is None:
        raise ValueError(f"Invalid domain '{domain}' for whitelist mutation")

    ins = pg_insert(WhitelistEntry).values(
        id=uuid4(),
        domain=canon,
        category=category,
        source="supervisor_mutation",
        approved_by=approved_by_supervisor,
        active=active,
    )
    stmt = ins.on_conflict_do_update(
        index_elements=["domain"],
        set_={
            "active": active,
            "category": category,
            "approved_by": approved_by_supervisor,
        },
    ).returning(WhitelistEntry)
    entry = (await session.execute(stmt)).scalar_one()

    # Sync indicator registry flag for matching domain, subdomain, and URL indicators
    candidates = (
        (
            await session.execute(
                select(Indicator).where(
                    Indicator.indicator_type.in_(
                        [IndicatorType.DOMAIN.value, IndicatorType.URL.value]
                    ),
                    Indicator.canonical_value.ilike(f"%{canon}%"),
                )
            )
        )
        .scalars()
        .all()
    )
    suffixes, wl_domains = await _load_effective_whitelist(session)
    for ind in candidates:
        effective = is_domain_whitelisted(
            ind.canonical_value, suffixes=suffixes, domains=wl_domains
        )
        if ind.canonical_value == canon or is_domain_whitelisted(
            ind.canonical_value, suffixes=set(), domains={canon}
        ):
            ind.is_whitelisted = effective if not active else True
            if active:
                ind.registry_status = RegistryStatus.WHITELISTED_BENIGN.value
    await session.commit()

    if audit_session is not None:
        await AuditService.append_event(
            audit_session,
            actor=approved_by_supervisor,
            action="whitelist:mutate",
            object_ref=f"whitelist:{canon}",
            details={"active": active, "category": category},
        )
    return entry


def indicator_scope_clause(unit: str, district: str) -> Any:
    """Allow access to indicators owned by scope OR linked via in-scope non-victim mention."""
    linked_in_scope = (
        select(Mention.id)
        .join(Complaint, Complaint.id == Mention.complaint_id)
        .where(
            Mention.indicator_id == Indicator.id,
            Mention.is_victim_pii.is_(False),
            Mention.mention_role != "victim",
            Complaint.unit == unit,
            Complaint.district == district,
        )
        .exists()
    )
    return or_((Indicator.unit == unit) & (Indicator.district == district), linked_in_scope)


async def indicator_has_in_scope_complaint(
    session: AsyncSession, *, indicator_id: UUID, unit: str, district: str
) -> bool:
    """Return True if indicator links to a non-victim complaint within caller's ABAC scope."""
    found = (
        await session.execute(
            select(Mention.id)
            .join(Complaint, Complaint.id == Mention.complaint_id)
            .where(
                Mention.indicator_id == indicator_id,
                Mention.is_victim_pii.is_(False),
                Mention.mention_role != "victim",
                Complaint.unit == unit,
                Complaint.district == district,
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    return found is not None


async def get_scoped_complaint_counts(
    session: AsyncSession,
    *,
    indicator_ids: list[UUID],
    unit: str,
    district: str,
) -> tuple[dict[UUID, int], dict[UUID, int]]:
    """Return (scoped_distinct_counts, total_distinct_counts) without leaking foreign IDs."""
    if not indicator_ids:
        return {}, {}
    total_rows = (
        await session.execute(
            select(Mention.indicator_id, func.count(func.distinct(Mention.complaint_id)))
            .where(
                Mention.indicator_id.in_(indicator_ids),
                Mention.is_victim_pii.is_(False),
                Mention.mention_role != "victim",
            )
            .group_by(Mention.indicator_id)
        )
    ).all()
    scoped_rows = (
        await session.execute(
            select(Mention.indicator_id, func.count(func.distinct(Mention.complaint_id)))
            .join(Complaint, Complaint.id == Mention.complaint_id)
            .where(
                Mention.indicator_id.in_(indicator_ids),
                Mention.is_victim_pii.is_(False),
                Mention.mention_role != "victim",
                Complaint.unit == unit,
                Complaint.district == district,
            )
            .group_by(Mention.indicator_id)
        )
    ).all()
    totals = {UUID(str(iid)): int(cnt) for iid, cnt in total_rows if iid is not None}
    scoped = {UUID(str(iid)): int(cnt) for iid, cnt in scoped_rows if iid is not None}
    return scoped, totals


async def reconcile_indicator_complaint_counts(
    session: AsyncSession, indicator_ids: list[UUID]
) -> None:
    """Recompute complaint_count from DISTINCT non-victim complaint links (GR-01)."""
    unique_ids = list({UUID(str(i)) for i in indicator_ids})
    if not unique_ids:
        return
    await session.execute(
        text(
            """
            WITH touched AS (
                SELECT unnest(CAST(:touched_ids AS uuid[])) AS id
            ),
            counts AS (
                SELECT t.id, COUNT(DISTINCT m.complaint_id)::int4 AS cnt
                FROM touched t
                LEFT JOIN mention m
                  ON m.indicator_id = t.id
                 AND m.is_victim_pii = false
                 AND m.mention_role <> 'victim'
                GROUP BY t.id
            )
            UPDATE indicator i
            SET complaint_count = counts.cnt,
                registry_status = CASE
                    WHEN i.is_whitelisted THEN 'whitelisted_benign'
                    WHEN i.registry_status = 'new' AND counts.cnt > 1
                        THEN 'previously_reported'
                    ELSE i.registry_status
                END
            FROM counts
            WHERE i.id = counts.id
            """
        ),
        {"touched_ids": unique_ids},
    )


async def find_pg_trgm_lookalikes(
    session: AsyncSession,
    *,
    domain: str,
    unit: str = "hq",
    district: str = "statewide",
    min_similarity: float = 0.45,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """Fast PostgreSQL pg_trgm GIN fuzzy lookup against indicator.canonical_value (LKA-5)."""
    is_global = (unit, district) == ("hq", "statewide")
    res = await session.execute(
        text(
            "SELECT id, canonical_value, registry_status, "
            "similarity(canonical_value, :dom) AS sim "
            "FROM indicator "
            "WHERE indicator_type = 'domain' "
            "AND (:is_global OR (unit = :unit AND district = :district) OR EXISTS ("
            "  SELECT 1 FROM mention m JOIN complaint c ON c.id = m.complaint_id "
            "  WHERE m.indicator_id = indicator.id AND m.is_victim_pii = false "
            "  AND m.mention_role <> 'victim' AND c.unit = :unit AND c.district = :district"
            ")) "
            "AND canonical_value % :dom "
            "AND similarity(canonical_value, :dom) >= :min_sim "
            "ORDER BY sim DESC LIMIT :lim"
        ),
        {
            "dom": domain.lower(),
            "min_sim": min_similarity,
            "lim": limit,
            "is_global": is_global,
            "unit": unit,
            "district": district,
        },
    )
    return [
        {
            "indicator_id": str(r.id),
            "domain": str(r.canonical_value),
            "registry_status": str(r.registry_status),
            "trgm_similarity": round(float(r.sim), 4),
        }
        for r in res.all()
    ]


async def scan_watchlist_against_registry(
    session: AsyncSession,
    *,
    actor: str,
    unit: str = "hq",
    district: str = "statewide",
    threshold: float = 78.0,
) -> dict[str, Any]:
    """Proactive lookalike job: scan registered domains against Brand Watchlist (LKA-6)."""
    engine = LookalikeEngine()
    stmt = select(Indicator.id, Indicator.canonical_value).where(
        Indicator.indicator_type == IndicatorType.DOMAIN.value,
        Indicator.is_whitelisted.is_(False),
    )
    if (unit, district) != ("hq", "statewide"):
        stmt = stmt.where(Indicator.unit == unit, Indicator.district == district)
    rows = (await session.execute(stmt)).all()

    flagged: list[dict[str, Any]] = []
    for iid, dom in rows:
        matches = engine.check_domain(str(dom), threshold=threshold)
        if matches:
            top = matches[0]
            flagged.append(
                {
                    "indicator_id": str(iid),
                    "domain": str(dom),
                    "target_brand": top.target_brand,
                    "target_domain": top.target_domain,
                    "similarity_score": top.similarity_score,
                    "signals": list(top.signals),
                }
            )
            session.add(
                Alert(
                    id=uuid4(),
                    indicator_id=iid,
                    severity="high",
                    title=f"Lookalike match: {dom} -> {top.target_domain}",
                    details=flagged[-1],
                )
            )
    await session.commit()
    return {
        "scanned_domains": len(rows),
        "flagged_count": len(flagged),
        "matches": flagged,
        "scanned_by": actor,
    }
