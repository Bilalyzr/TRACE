"""pgcrypto column-level encryption helpers for victim-attributed PII (EXT-7)."""

from __future__ import annotations

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from trace_api.config import get_settings


def load_pii_key() -> str:
    """Resolve the victim PII encryption key from OpenBao (if configured) or environment."""
    settings = get_settings()
    if settings.openbao_token and settings.openbao_addr:
        try:
            resp = httpx.get(
                f"{settings.openbao_addr.rstrip('/')}/v1/secret/data/trace/pii",
                headers={"X-Vault-Token": settings.openbao_token},
                timeout=2.0,
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {}).get("data", {})
                if isinstance(data.get("key"), str) and data["key"]:
                    return str(data["key"])
        except httpx.HTTPError:
            pass
    return settings.pii_encryption_key


async def encrypt_pii(session: AsyncSession, plaintext: str, key: str | None = None) -> bytes:
    """Encrypt victim-attributed PII using PostgreSQL pgcrypto pgp_sym_encrypt."""
    enc_key = key or load_pii_key()
    result = await session.execute(
        text("SELECT pgp_sym_encrypt(:plaintext, :key, 'cipher-algo=aes256, s2k-mode=1')"),
        {"plaintext": plaintext, "key": enc_key},
    )
    encrypted = result.scalar_one()
    return bytes(encrypted)


async def decrypt_pii(session: AsyncSession, ciphertext: bytes, key: str | None = None) -> str:
    """Decrypt victim-attributed PII using PostgreSQL pgcrypto pgp_sym_decrypt."""
    enc_key = key or load_pii_key()
    result = await session.execute(
        text("SELECT pgp_sym_decrypt(:ciphertext, :key)"),
        {"ciphertext": ciphertext, "key": enc_key},
    )
    return str(result.scalar_one())
