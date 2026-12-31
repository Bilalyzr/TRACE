"""High-throughput PostgreSQL bulk persistence for NCRP/CCW ingestion batches."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import yaml
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from trace_worker_core import PreparedBatch, prepare_ingest_batch

from trace_api.audit import AuditService
from trace_api.db.crypto import load_pii_key
from trace_api.db.models import ConfigVersion, IngestBatch, WhitelistEntry
from trace_domain import IndicatorType, MentionRole, RegistryStatus
from trace_extract import canonicalize_indicator


@dataclass(frozen=True)
class BatchIngestOutcome:
    batch_id: UUID
    status: str
    file_sha256: str
    storage_uri: str
    mapping_profile: str
    schema_fingerprint: str
    schema_confidence: float
    column_map: dict[str, str]
    requires_schema_confirmation: bool
    total_rows: int
    accepted_count: int
    rejected_count: int
    duplicate_count: int


@lru_cache(maxsize=2)
def _parse_static_whitelist(content: str) -> tuple[frozenset[str], frozenset[str]]:
    """Cache parsing by exact content, never a mutable or database-backed decision."""
    raw = yaml.safe_load(content) or {}
    return (
        frozenset(str(s).strip().lower() for s in raw.get("suffix_allowlist", [])),
        frozenset(str(d).strip().lower() for d in raw.get("trusted_domains", [])),
    )


def _load_static_whitelist() -> tuple[set[str], set[str]]:
    candidates = [
        Path("config/whitelists/trusted_domains.yaml"),
        Path(__file__).resolve().parents[5] / "config" / "whitelists" / "trusted_domains.yaml",
    ]
    for p in candidates:
        if p.exists():
            suffixes, domains = _parse_static_whitelist(p.read_text(encoding="utf-8"))
            return set(suffixes), set(domains)
    return {"gov.in", "nic.in"}, {"sbi.co.in", "cybercrime.gov.in"}


def is_domain_whitelisted(domain_or_url: str, *, suffixes: set[str], domains: set[str]) -> bool:
    raw = str(domain_or_url or "").strip().lower()
    host = (urlsplit(raw).hostname or raw) if "://" in raw else raw.split("/")[0].split(":")[0]
    host = host.strip(".")
    candidates: set[str] = set()
    if host:
        candidates.add(host)
    canon = canonicalize_indicator(IndicatorType.DOMAIN, domain_or_url)
    if canon is not None:
        candidates.add(canon)
    if not candidates:
        return False
    for c in candidates:
        if c in domains or any(c.endswith(f".{d}") for d in domains):
            return True
        if any(c == suf or c.endswith(f".{suf}") for suf in suffixes):
            return True
    return False


async def _get_known_schema_fingerprints(session: AsyncSession) -> set[str]:
    rows = (
        (
            await session.execute(
                select(ConfigVersion.sha256).where(
                    ConfigVersion.config_type == "mapping_profile_confirmed"
                )
            )
        )
        .scalars()
        .all()
    )
    return {str(r) for r in rows}


async def _record_confirmed_schema(
    session: AsyncSession,
    *,
    fingerprint: str,
    profile_id: str,
    column_map: dict[str, str],
    actor: str,
) -> None:
    existing = (
        await session.execute(
            select(ConfigVersion.id).where(
                ConfigVersion.config_type == "mapping_profile_confirmed",
                ConfigVersion.sha256 == fingerprint,
            )
        )
    ).scalar_one_or_none()
    if existing is None:
        session.add(
            ConfigVersion(
                id=uuid4(),
                config_type="mapping_profile_confirmed",
                version_tag=profile_id,
                sha256=fingerprint,
                payload={"column_map": column_map},
                published_by=actor,
            )
        )


async def _load_effective_whitelist(session: AsyncSession) -> tuple[set[str], set[str]]:
    suffixes, static_domains = _load_static_whitelist()
    db_domains = (
        (
            await session.execute(
                select(WhitelistEntry.domain).where(WhitelistEntry.active.is_(True))
            )
        )
        .scalars()
        .all()
    )
    return suffixes, static_domains | {str(d).lower() for d in db_domains}


async def ingest_batch_file(
    session: AsyncSession,
    *,
    raw_bytes: bytes,
    filename: str,
    actor: str,
    unit: str = "hq",
    district: str = "statewide",
    forced_profile_id: str | None = None,
    confirm_schema: bool = False,
    audit_session: AsyncSession | None = None,
) -> BatchIngestOutcome:
    """Ingest an NCRP/CCW batch file with WORM storage, idempotency, and bulk upserts."""
    known_fps = await _get_known_schema_fingerprints(session)
    prepared: PreparedBatch = prepare_ingest_batch(
        raw_bytes,
        filename=filename,
        default_unit=unit,
        default_district=district,
        forced_profile_id=forced_profile_id,
        schema_confirmed=confirm_schema,
        known_fingerprints=known_fps,
    )

    batch_id = uuid4()
    if prepared.requires_schema_confirmation:
        batch = IngestBatch(
            id=batch_id,
            source_name=filename,
            unit=unit,
            district=district,
            file_sha256=prepared.stored_evidence.sha256,
            storage_uri=prepared.stored_evidence.storage_uri,
            mapping_profile=prepared.profile_match.profile.profile_id,
            schema_confirmed=False,
            record_count=prepared.total_rows,
            accepted_count=0,
            rejected_count=0,
            duplicate_count=0,
            rejection_report=[],
            status="awaiting_schema_confirmation",
            created_by=actor,
        )
        session.add(batch)
        await session.commit()
        return BatchIngestOutcome(
            batch_id=batch_id,
            status="awaiting_schema_confirmation",
            file_sha256=prepared.stored_evidence.sha256,
            storage_uri=prepared.stored_evidence.storage_uri,
            mapping_profile=prepared.profile_match.profile.profile_id,
            schema_fingerprint=prepared.profile_match.schema_fingerprint,
            schema_confidence=prepared.profile_match.confidence,
            column_map=prepared.profile_match.column_map,
            requires_schema_confirmation=True,
            total_rows=prepared.total_rows,
            accepted_count=0,
            rejected_count=0,
            duplicate_count=0,
        )

    await _record_confirmed_schema(
        session,
        fingerprint=prepared.profile_match.schema_fingerprint,
        profile_id=prepared.profile_match.profile.profile_id,
        column_map=prepared.profile_match.column_map,
        actor=actor,
    )

    rejection_dicts = [
        {
            "sheet": r.sheet,
            "row_number": r.row_number,
            "complaint_id": r.complaint_id,
            "reason": r.reason,
        }
        for r in prepared.rejections
    ]
    batch = IngestBatch(
        id=batch_id,
        source_name=filename,
        unit=unit,
        district=district,
        file_sha256=prepared.stored_evidence.sha256,
        storage_uri=prepared.stored_evidence.storage_uri,
        mapping_profile=prepared.profile_match.profile.profile_id,
        schema_confirmed=True,
        record_count=prepared.total_rows,
        accepted_count=0,
        rejected_count=len(rejection_dicts),
        duplicate_count=0,
        rejection_report=rejection_dicts,
        status="processing",
        created_by=actor,
    )
    session.add(batch)
    await session.flush()

    # Bulk insert complaints using PostgreSQL UNNEST arrays for maximum asyncpg throughput
    pii_key = load_pii_key()
    inserted_by_key: dict[tuple[str, str], UUID] = {}
    row_lookup: dict[tuple[str, str], Any] = {
        (row.ncrp_id, row.content_sha256): row for row in prepared.valid_rows
    }

    valid_list = list(prepared.valid_rows)
    if (unit, district) != ("hq", "statewide"):
        from dataclasses import replace as _dc_replace

        valid_list = [_dc_replace(r, unit=unit, district=district) for r in valid_list]
    if valid_list:
        c_stmt = text(
            """
            INSERT INTO complaint (
                id, batch_id, external_ref, ncrp_id, content_sha256, file_sha256,
                source_sheet, source_row_number, language, loss_amount, unit,
                district, fraud_category, narrative_redacted, suspect_details,
                victim_pii_enc, reported_at
            )
            SELECT
                u.id, :batch_id, u.external_ref, u.ncrp_id, u.content_sha256, u.file_sha256,
                u.source_sheet, u.source_row_number, u.language, u.loss_amount, u.unit,
                u.district, u.fraud_category, u.narrative_redacted, u.suspect_details,
                CASE
                    WHEN u.pii_plain IS NOT NULL
                    THEN pgp_sym_encrypt(u.pii_plain, :pii_key, 'cipher-algo=aes256, s2k-mode=1')
                    ELSE NULL
                END,
                u.reported_at
            FROM unnest(
                CAST(:ids AS uuid[]),
                CAST(:ext_refs AS text[]),
                CAST(:ncrp_ids AS text[]),
                CAST(:content_shas AS text[]),
                CAST(:file_shas AS text[]),
                CAST(:sheets AS text[]),
                CAST(:row_nums AS int4[]),
                CAST(:langs AS text[]),
                CAST(:amounts AS float8[]),
                CAST(:units AS text[]),
                CAST(:districts AS text[]),
                CAST(:cats AS text[]),
                CAST(:narratives AS text[]),
                CAST(:suspect_details AS text[]),
                CAST(:pii_plains AS text[]),
                CAST(:reported_ats AS timestamptz[])
            ) AS u(
                id, external_ref, ncrp_id, content_sha256, file_sha256,
                source_sheet, source_row_number, language, loss_amount, unit,
                district, fraud_category, narrative_redacted, suspect_details,
                pii_plain, reported_at
            )
            ON CONFLICT (ncrp_id, content_sha256) DO NOTHING
            RETURNING id, ncrp_id, content_sha256
            """
        )
        res = await session.execute(
            c_stmt,
            {
                "batch_id": batch_id,
                "pii_key": pii_key,
                "ids": [uuid4() for _ in valid_list],
                "ext_refs": [f"{r.ncrp_id}:{r.content_sha256[:12]}" for r in valid_list],
                "ncrp_ids": [r.ncrp_id for r in valid_list],
                "content_shas": [r.content_sha256 for r in valid_list],
                "file_shas": [r.file_sha256 for r in valid_list],
                "sheets": [r.source_sheet for r in valid_list],
                "row_nums": [r.source_row_number for r in valid_list],
                "langs": [r.language for r in valid_list],
                "amounts": [r.loss_amount for r in valid_list],
                "units": [r.unit for r in valid_list],
                "districts": [r.district for r in valid_list],
                "cats": [r.category for r in valid_list],
                "narratives": [r.narrative for r in valid_list],
                "suspect_details": [r.suspect_details for r in valid_list],
                "pii_plains": [r.victim_pii_payload for r in valid_list],
                "reported_ats": [r.reported_at for r in valid_list],
            },
        )
        for cid, ncrp_id, csha in res.all():
            assert cid is not None
            inserted_by_key[(str(ncrp_id), str(csha))] = UUID(str(cid))

    accepted_count = len(inserted_by_key)
    duplicate_count = len(valid_list) - accepted_count

    # Aggregate extracted indicators ONLY for newly inserted complaints
    suffixes, wl_domains = await _load_effective_whitelist(session)
    indicator_agg: dict[tuple[str, str], dict[str, Any]] = {}
    mention_links: list[tuple[UUID, str, str, str | None]] = []
    review_mention_rows: list[dict[str, Any]] = []

    for key, complaint_id in inserted_by_key.items():
        parsed_row = row_lookup[key]
        for ind in parsed_row.extracted_indicators:
            itype = ind.indicator_type.value
            canon = ind.canonical_value
            ik = (itype, canon)
            if ik not in indicator_agg:
                whitelisted = (
                    is_domain_whitelisted(canon, suffixes=suffixes, domains=wl_domains)
                    if ind.indicator_type in (IndicatorType.DOMAIN, IndicatorType.URL)
                    else False
                )
                indicator_agg[ik] = {
                    "id": uuid4(),
                    "indicator_type": itype,
                    "canonical_value": canon,
                    "registry_status": (
                        RegistryStatus.WHITELISTED_BENIGN.value
                        if whitelisted
                        else RegistryStatus.NEW.value
                    ),
                    "is_whitelisted": whitelisted,
                    "unit": parsed_row.unit,
                    "district": parsed_row.district,
                    "complaint_count": 1,
                }
            mention_links.append(
                (
                    complaint_id,
                    itype,
                    canon,
                    ind.raw_value if ind.indicator_type == IndicatorType.URL else None,
                )
            )
        for rm in getattr(parsed_row, "review_mentions", ()):
            review_mention_rows.append(
                {
                    "id": uuid4(),
                    "complaint_id": complaint_id,
                    "mention_role": rm.mention_role,
                    "is_victim_pii": bool(rm.is_victim_pii),
                    "pii_plain": rm.raw_value if rm.is_victim_pii else None,
                    "context_snippet": (
                        "[VICTIM_PII_ENCRYPTED]" if rm.is_victim_pii else rm.context_snippet[:200]
                    ),
                }
            )

    # Bulk upsert indicators via UNNEST (distinct complaint_count reconciled below)
    indicator_id_map: dict[tuple[str, str], UUID] = {}
    ind_values = list(indicator_agg.values())
    if ind_values:
        i_stmt = text(
            """
            INSERT INTO indicator (
                id, indicator_type, canonical_value, registry_status,
                is_whitelisted, unit, district, complaint_count
            )
            SELECT * FROM unnest(
                CAST(:ids AS uuid[]),
                CAST(:types AS text[]),
                CAST(:canons AS text[]),
                CAST(:statuses AS text[]),
                CAST(:whitelisted AS bool[]),
                CAST(:units AS text[]),
                CAST(:districts AS text[]),
                CAST(:counts AS int4[])
            )
            ON CONFLICT (indicator_type, canonical_value) DO UPDATE SET
                last_seen_at = now(),
                registry_status = CASE
                    WHEN indicator.is_whitelisted THEN 'whitelisted_benign'
                    ELSE indicator.registry_status
                END
            RETURNING id, indicator_type, canonical_value
            """
        )
        res = await session.execute(
            i_stmt,
            {
                "ids": [v["id"] for v in ind_values],
                "types": [v["indicator_type"] for v in ind_values],
                "canons": [v["canonical_value"] for v in ind_values],
                "statuses": [v["registry_status"] for v in ind_values],
                "whitelisted": [v["is_whitelisted"] for v in ind_values],
                "units": [v["unit"] for v in ind_values],
                "districts": [v["district"] for v in ind_values],
                "counts": [v["complaint_count"] for v in ind_values],
            },
        )
        for iid, itype, canon in res.all():
            indicator_id_map[(str(itype), str(canon))] = UUID(str(iid))

    # Bulk insert suspect indicator mentions via UNNEST
    m_ids: list[UUID] = []
    m_cids: list[UUID] = []
    m_iids: list[UUID] = []
    m_roles: list[str] = []
    m_snips: list[str] = []
    role_val = MentionRole.SUSPECT.value
    seen_mention_pairs: set[tuple[UUID, UUID]] = set()
    m_urls: list[str | None] = []
    for complaint_id, itype, canon, input_url in mention_links:
        found_iid = indicator_id_map.get((itype, canon))
        if found_iid is not None and (complaint_id, found_iid) not in seen_mention_pairs:
            seen_mention_pairs.add((complaint_id, found_iid))
            m_ids.append(uuid4())
            m_cids.append(complaint_id)
            m_iids.append(found_iid)
            m_roles.append(role_val)
            m_urls.append(input_url)
            m_snips.append(f"{itype}:{canon}"[:200])

    if m_ids:
        m_stmt = text(
            """
            INSERT INTO mention (
                id, complaint_id, indicator_id, mention_role, is_victim_pii,
                context_snippet, input_url
            )
            SELECT u.id, u.cid, u.iid, u.role, false, u.snip, u.input_url
            FROM unnest(
                CAST(:ids AS uuid[]),
                CAST(:cids AS uuid[]),
                CAST(:iids AS uuid[]),
                CAST(:roles AS text[]),
                CAST(:snips AS text[]), CAST(:urls AS text[])
            ) AS u(id, cid, iid, role, snip, input_url)
            """
        )
        await session.execute(
            m_stmt,
            {
                "ids": m_ids,
                "cids": m_cids,
                "iids": m_iids,
                "roles": m_roles,
                "snips": m_snips,
                "urls": m_urls,
            },
        )

        # Reconcile complaint_count from DISTINCT non-victim complaint associations (GR-01)
        touched_iids = list(set(m_iids))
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
                SET complaint_count = GREATEST(counts.cnt, 1),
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
            {"touched_ids": touched_iids},
        )

    # Persist victim (encrypted), platform_reference, and unattributed narrative mentions
    if review_mention_rows:
        await session.execute(
            text(
                """
                INSERT INTO mention (
                    id, complaint_id, indicator_id, mention_role,
                    is_victim_pii, encrypted_value, context_snippet
                )
                SELECT
                    u.id, u.cid, NULL, u.role, u.is_vic,
                    CASE
                        WHEN u.pii_plain IS NOT NULL
                        THEN pgp_sym_encrypt(
                            u.pii_plain, :pii_key, 'cipher-algo=aes256, s2k-mode=1'
                        )
                        ELSE NULL
                    END,
                    u.snip
                FROM unnest(
                    CAST(:ids AS uuid[]),
                    CAST(:cids AS uuid[]),
                    CAST(:roles AS text[]),
                    CAST(:is_vics AS bool[]),
                    CAST(:pii_plains AS text[]),
                    CAST(:snips AS text[])
                ) AS u(id, cid, role, is_vic, pii_plain, snip)
                """
            ),
            {
                "pii_key": pii_key,
                "ids": [r["id"] for r in review_mention_rows],
                "cids": [r["complaint_id"] for r in review_mention_rows],
                "roles": [r["mention_role"] for r in review_mention_rows],
                "is_vics": [r["is_victim_pii"] for r in review_mention_rows],
                "pii_plains": [r["pii_plain"] for r in review_mention_rows],
                "snips": [r["context_snippet"] for r in review_mention_rows],
            },
        )

    # The batch, suspect links and operations become visible in the same commit.
    if m_ids:
        await session.execute(
            text("""
            INSERT INTO workflow_operation (id,logical_key,indicator_id,batch_id,provenance)
            SELECT gen_random_uuid(),
                   'batch:' || CAST(CAST(:batch AS uuid) AS text) || ':' || i.id::text,
                   i.id, CAST(:batch AS uuid), 'batch'
            FROM indicator i WHERE i.indicator_type IN ('url','domain') AND NOT i.is_whitelisted
              AND EXISTS (SELECT 1 FROM mention m JOIN complaint c ON c.id=m.complaint_id
                  WHERE c.batch_id=CAST(:batch AS uuid) AND m.indicator_id=i.id
                    AND c.unit=i.unit AND c.district=i.district
                    AND m.mention_role='suspect' AND NOT m.is_victim_pii)
            ON CONFLICT (logical_key) DO NOTHING
        """),
            {"batch": batch_id},
        )

    batch.accepted_count = accepted_count
    batch.duplicate_count = duplicate_count
    batch.status = "completed"
    await session.commit()

    if audit_session is not None:
        await AuditService.append_event(
            audit_session,
            actor=actor,
            action="ingest:batch",
            object_ref=f"batch:{batch_id}",
            details={
                "filename": filename,
                "file_sha256": prepared.stored_evidence.sha256,
                "accepted": accepted_count,
                "rejected": len(rejection_dicts),
                "duplicates": duplicate_count,
            },
        )

    return BatchIngestOutcome(
        batch_id=batch_id,
        status="completed",
        file_sha256=prepared.stored_evidence.sha256,
        storage_uri=prepared.stored_evidence.storage_uri,
        mapping_profile=prepared.profile_match.profile.profile_id,
        schema_fingerprint=prepared.profile_match.schema_fingerprint,
        schema_confidence=prepared.profile_match.confidence,
        column_map=prepared.profile_match.column_map,
        requires_schema_confirmation=False,
        total_rows=prepared.total_rows,
        accepted_count=accepted_count,
        rejected_count=len(rejection_dicts),
        duplicate_count=duplicate_count,
    )


def hash_canonical_seed_row(indicator_type: str, canonical_value: str) -> str:
    return hashlib.sha256(f"{indicator_type}:{canonical_value}".encode()).hexdigest()
