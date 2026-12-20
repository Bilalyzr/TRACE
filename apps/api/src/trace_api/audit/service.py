"""Append-only hash-chained AuditService (M20: AUD-1 to AUD-4)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from trace_api.db.models import AuditEvent
from trace_domain import AuditChainVerifyResult, AuditEventRecord

GENESIS_HASH = "0" * 64


def canonical_audit_json(
    *,
    ts: datetime,
    actor: str,
    action: str,
    object_ref: str,
    details: dict[str, Any],
) -> str:
    """Produce deterministic canonical JSON for audit event hashing."""
    ts_utc = ts.astimezone(UTC) if ts.tzinfo is not None else ts.replace(tzinfo=UTC)
    payload = {
        "ts": ts_utc.isoformat(timespec="microseconds"),
        "actor": actor,
        "action": action,
        "object_ref": object_ref,
        "details": details,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_audit_hash(
    *,
    prev_hash: str,
    ts: datetime,
    actor: str,
    action: str,
    object_ref: str,
    details: dict[str, Any],
) -> str:
    """Compute SHA-256(prev_hash || canonical_json(ts, actor, action, object_ref, details))."""
    canonical = canonical_audit_json(
        ts=ts,
        actor=actor,
        action=action,
        object_ref=object_ref,
        details=details,
    )
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


class AuditService:
    """Writes and verifies tamper-evident hash-chained audit_event rows."""

    @staticmethod
    async def append_event(
        session: AsyncSession,
        *,
        actor: str,
        action: str,
        object_ref: str,
        details: dict[str, Any] | None = None,
        model_version: str | None = None,
        prompt_template_hash: str | None = None,
        ruleset_version: str | None = None,
        ts: datetime | None = None,
    ) -> AuditEventRecord:
        """Append an immutable audit event using the dedicated trace_audit_writer role."""
        merged_details: dict[str, Any] = dict(details or {})
        if model_version is not None:
            merged_details.setdefault("model_version", model_version)
        if prompt_template_hash is not None:
            merged_details.setdefault("prompt_template_hash", prompt_template_hash)
        if ruleset_version is not None:
            merged_details.setdefault("ruleset_version", ruleset_version)

        event_ts = (ts or datetime.now(UTC)).astimezone(UTC)
        event_id = uuid4()

        # Serialize chain tips safely across concurrent writers
        await session.execute(text("SELECT pg_advisory_xact_lock(7472616365)"))
        prev_row = (
            await session.execute(
                select(AuditEvent.hash).order_by(AuditEvent.seq_no.desc()).limit(1)
            )
        ).first()
        prev_hash = str(prev_row[0]) if prev_row is not None else GENESIS_HASH

        event_hash = compute_audit_hash(
            prev_hash=prev_hash,
            ts=event_ts,
            actor=actor,
            action=action,
            object_ref=object_ref,
            details=merged_details,
        )

        row = AuditEvent(
            id=event_id,
            ts=event_ts,
            actor=actor,
            action=action,
            object_ref=object_ref,
            details=merged_details,
            prev_hash=prev_hash,
            hash=event_hash,
        )
        session.add(row)
        await session.flush()
        await session.commit()

        return AuditEventRecord(
            id=row.id,
            seq_no=row.seq_no,
            ts=row.ts,
            actor=row.actor,
            action=row.action,
            object_ref=row.object_ref,
            details=row.details,
            prev_hash=row.prev_hash,
            hash=row.hash,
        )

    @staticmethod
    async def list_events(
        session: AsyncSession,
        *,
        limit: int = 100,
        offset: int = 0,
        actor: str | None = None,
        action: str | None = None,
    ) -> list[AuditEventRecord]:
        stmt = select(AuditEvent).order_by(AuditEvent.seq_no.desc()).limit(limit).offset(offset)
        if actor:
            stmt = stmt.where(AuditEvent.actor == actor)
        if action:
            stmt = stmt.where(AuditEvent.action == action)
        rows = (await session.execute(stmt)).scalars().all()
        return [
            AuditEventRecord(
                id=r.id,
                seq_no=r.seq_no,
                ts=r.ts,
                actor=r.actor,
                action=r.action,
                object_ref=r.object_ref,
                details=r.details,
                prev_hash=r.prev_hash,
                hash=r.hash,
            )
            for r in rows
        ]

    @staticmethod
    async def verify_chain(session: AsyncSession) -> AuditChainVerifyResult:
        """Verify every link in audit_event and pinpoint the first broken seq/id if tampered."""
        rows = (
            (await session.execute(select(AuditEvent).order_by(AuditEvent.seq_no.asc())))
            .scalars()
            .all()
        )

        expected_prev = GENESIS_HASH
        checked = 0
        latest_hash: str | None = None

        for row in rows:
            checked += 1
            if row.prev_hash != expected_prev:
                return AuditChainVerifyResult(
                    valid=False,
                    checked_count=checked,
                    first_broken_seq=row.seq_no,
                    first_broken_id=UUID(str(row.id)),
                    reason=(
                        f"prev_hash mismatch at seq_no={row.seq_no}: "
                        f"expected {expected_prev}, got {row.prev_hash}"
                    ),
                    latest_hash=latest_hash,
                )

            recomputed = compute_audit_hash(
                prev_hash=row.prev_hash,
                ts=row.ts,
                actor=row.actor,
                action=row.action,
                object_ref=row.object_ref,
                details=row.details,
            )
            if recomputed != row.hash:
                return AuditChainVerifyResult(
                    valid=False,
                    checked_count=checked,
                    first_broken_seq=row.seq_no,
                    first_broken_id=UUID(str(row.id)),
                    reason=(
                        f"hash mismatch at seq_no={row.seq_no}: "
                        f"expected {recomputed}, stored {row.hash}"
                    ),
                    latest_hash=latest_hash,
                )

            expected_prev = row.hash
            latest_hash = row.hash

        return AuditChainVerifyResult(
            valid=True,
            checked_count=checked,
            latest_hash=latest_hash,
        )
