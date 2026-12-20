"""Ed25519-signed daily root-hash anchoring job (AUD-4)."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from trace_api.audit.service import GENESIS_HASH
from trace_api.config import get_settings
from trace_api.db.models import AuditEvent
from trace_domain import DailyAnchorReport


def load_anchor_signing_key() -> Ed25519PrivateKey:
    """Load deterministic Ed25519 key from settings/OpenBao, or generate ephemeral dev key."""
    seed_hex = get_settings().audit_anchor_ed25519_seed_hex.strip()
    if seed_hex:
        seed = bytes.fromhex(seed_hex)
        if len(seed) != 32:
            raise ValueError("TRACE_AUDIT_ANCHOR_ED25519_SEED_HEX must be 32 bytes (64 hex chars)")
        return Ed25519PrivateKey.from_private_bytes(seed)
    return Ed25519PrivateKey.generate()


async def build_daily_anchor_report(
    session: AsyncSession,
    *,
    anchor_date: date | None = None,
    signing_key: Ed25519PrivateKey | None = None,
) -> DailyAnchorReport:
    """Anchor the daily audit_event root hash with an Ed25519 signature."""
    target_day = anchor_date or datetime.now(UTC).date()
    day_start = datetime(target_day.year, target_day.month, target_day.day, tzinfo=UTC)
    day_end = day_start + timedelta(days=1)

    hashes = (
        (
            await session.execute(
                select(AuditEvent.hash)
                .where(AuditEvent.ts >= day_start, AuditEvent.ts < day_end)
                .order_by(AuditEvent.seq_no.asc())
            )
        )
        .scalars()
        .all()
    )

    event_count = len(hashes)
    root_hash = str(hashes[-1]) if event_count > 0 else GENESIS_HASH

    key = signing_key or load_anchor_signing_key()
    date_str = target_day.isoformat()
    message = f"{date_str}|{event_count}|{root_hash}".encode()
    signature_hex = key.sign(message).hex()
    public_key_hex = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    return DailyAnchorReport(
        anchor_date=date_str,
        event_count=event_count,
        root_hash=root_hash,
        signature_hex=signature_hex,
        public_key_hex=public_key_hex,
    )
