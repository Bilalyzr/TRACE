"""Strict offline validators and canonicalisers for all 18 TRACE indicator types."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qs, urlsplit, urlunsplit

import idna
import phonenumbers
import tldextract
import yaml
from email_validator import EmailNotValidError, validate_email

from trace_domain import IndicatorType

_PSL_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)

_IFSC_RE = re.compile(r"^[A-Z]{4}0[A-Z0-9]{6}$")
_BANK_ACCT_RE = re.compile(r"^\d{9,18}$")
_UPI_RE = re.compile(r"^([a-z0-9._-]{2,64})@([a-z0-9]{2,32})$")
_ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_APP_PKG_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+){2,}$")

# Exact reserved fixture identifiers allowed ONLY when TRACE_SYNTHETIC_RANGE=1
_SYNTHETIC_FIXTURE_HOSTS = frozenset({"trace-fixture.test", "trace-unavailable.test"})
_SYNTHETIC_FIXTURE_EMAILS = frozenset({"victim@demo", "reported@demo"})
_SYNTHETIC_RANGE_URLS = frozenset(
    f"http://scam-range.test:8099/sites/{slug}"
    for slug in (
        "06-upi-qr",
        "14-cluster-a",
        "14-cluster-b",
        "14-cluster-c",
        "unavailable",
        "syn001-job",
        *(f"ca02-{i:02}" for i in range(1, 11)),
    )
)


def is_synthetic_range_enabled() -> bool:
    """True strictly when explicit test/lab flag TRACE_SYNTHETIC_RANGE=1 is set."""
    return os.getenv("TRACE_SYNTHETIC_RANGE") == "1"


def is_synthetic_fixture_email(raw: str) -> bool:
    """Return True for reserved @demo fixture addresses when TRACE_SYNTHETIC_RANGE=1."""
    return is_synthetic_range_enabled() and raw.strip().lower() in _SYNTHETIC_FIXTURE_EMAILS


# Default fallback PSP handles if config/psp_handles.yaml is not on disk
_DEFAULT_PSP_HANDLES = frozenset(
    {
        "okicici",
        "okaxis",
        "okhdfcbank",
        "oksbi",
        "ybl",
        "ibl",
        "axl",
        "paytm",
        "icici",
        "sbi",
        "apl",
        "fbl",
        "upi",
        "hdfcbank",
        "kotak",
        "airtel",
        "jio",
        "freecharge",
        "slice",
        "naviaxis",
    }
)


@lru_cache(maxsize=1)
def load_ifsc_bank_prefixes() -> dict[str, str]:
    data_path = Path(__file__).resolve().parent / "data" / "ifsc_banks.json"
    raw = json.loads(data_path.read_text(encoding="utf-8"))
    prefixes = raw.get("bank_prefixes", {})
    return {str(k).upper(): str(v) for k, v in prefixes.items()}


@lru_cache(maxsize=4)
def load_psp_handles(config_path: str | None = None) -> frozenset[str]:
    candidates = [
        Path(config_path) if config_path else None,
        Path("config/psp_handles.yaml"),
        Path(__file__).resolve().parents[4] / "config" / "psp_handles.yaml",
    ]
    for path in candidates:
        if path is not None and path.exists():
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            handles = data.get("psp_handles", [])
            if handles:
                return frozenset(str(h).strip().lower() for h in handles) | _DEFAULT_PSP_HANDLES
    return _DEFAULT_PSP_HANDLES


# ---------------------------------------------------------------------------
# Pure-Python Keccak-256 (for offline Ethereum EIP-55 checksum verification)
# ---------------------------------------------------------------------------
_KECCAK_RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = 0xFFFFFFFFFFFFFFFF


def _rot64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(state: list[list[int]]) -> None:
    for rc in _KECCAK_RC:
        c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rot64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rot64(state[x][y], _KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        state[0][0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute pre-NIST Keccak-256 digest (rate=136 bytes)."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    state = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
            state[i % 5][i // 5] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):
        out.extend(state[i % 5][i // 5].to_bytes(8, "little"))
    return bytes(out)


def _b58check_decode(addr: str) -> bytes | None:
    if not addr or any(ch not in _B58_ALPHABET for ch in addr):
        return None
    n = 0
    for ch in addr:
        n = n * 58 + _B58_ALPHABET.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    leading_zeros = len(addr) - len(addr.lstrip("1"))
    full = (b"\x00" * leading_zeros) + raw
    if len(full) < 5:
        return None
    payload, checksum = full[:-4], full[-4:]
    digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return payload if digest == checksum else None


def _bech32_polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= _BECH32_GEN[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def is_valid_btc_bech32(addr: str) -> bool:
    """Validate Bitcoin SegWit Bech32/Bech32m address."""
    lower = addr.lower()
    if addr != lower and addr != addr.upper():
        return False
    if not lower.startswith("bc1") or "1" not in lower:
        return False
    hrp, data_part = lower.rsplit("1", 1)
    if len(data_part) < 6 or any(c not in _BECH32_CHARSET for c in data_part):
        return False
    data = [_BECH32_CHARSET.index(c) for c in data_part]
    pm = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    return pm in (1, 0x2BC830A3)


def is_valid_eth_eip55(addr: str) -> bool:
    """Validate Ethereum address; if mixed-case, strictly verify EIP-55 checksum."""
    if not _ETH_RE.match(addr):
        return False
    hex_part = addr[2:]
    if hex_part == hex_part.lower() or hex_part == hex_part.upper():
        return True
    digest_hex = keccak256(hex_part.lower().encode("ascii")).hex()
    for i, ch in enumerate(hex_part):
        if ch.isalpha():
            nibble = int(digest_hex[i], 16)
            expected = ch.upper() if nibble >= 8 else ch.lower()
            if ch != expected:
                return False
    return True


@lru_cache(maxsize=8192)
def canonicalize_crypto(addr: str) -> str | None:
    """Validate BTC (Base58Check/Bech32), ETH (EIP-55), or TRON (Base58Check)."""
    candidate = addr.strip()
    if candidate.startswith(("1", "3")) and 26 <= len(candidate) <= 35:
        payload = _b58check_decode(candidate)
        if payload is not None and payload[0] in (0x00, 0x05) and len(payload) == 21:
            return candidate
        return None
    if candidate.lower().startswith("bc1") and is_valid_btc_bech32(candidate):
        return candidate.lower()
    if candidate.startswith("T") and len(candidate) == 34:
        payload = _b58check_decode(candidate)
        if payload is not None and payload[0] == 0x41 and len(payload) == 21:
            return candidate
        return None
    if is_valid_eth_eip55(candidate):
        hex_part = candidate[2:].lower()
        digest_hex = keccak256(hex_part.encode("ascii")).hex()
        checksummed = "".join(
            ch.upper() if (ch.isalpha() and int(digest_hex[i], 16) >= 8) else ch
            for i, ch in enumerate(hex_part)
        )
        return f"0x{checksummed}"
    return None


def canonicalize_domain(raw: str) -> str | None:
    """Extract and lowercase PSL registrable domain with IDNA punycode encoding."""
    cleaned = raw.strip().rstrip(".,;:!?)\"'").lower()
    if not cleaned:
        return None
    if "://" in cleaned:
        cleaned = urlsplit(cleaned).hostname or ""
    else:
        cleaned = cleaned.split("/", 1)[0].split(":", 1)[0]
    if not cleaned or "@" in cleaned:
        return None
    if is_synthetic_range_enabled() and cleaned in _SYNTHETIC_FIXTURE_HOSTS:
        return cleaned
    return _canonicalize_public_domain(cleaned)


@lru_cache(maxsize=8192)
def _canonicalize_public_domain(cleaned: str) -> str | None:
    if cleaned.isascii() and "xn--" not in cleaned:
        ascii_host = cleaned
    else:
        try:
            ascii_host = idna.encode(cleaned, uts46=True).decode("ascii").lower()
        except idna.IDNAError:
            return None
    ext = _PSL_EXTRACTOR(ascii_host)
    if not ext.domain or not ext.suffix:
        return None
    return f"{ext.domain}.{ext.suffix}".lower()


def canonicalize_url(raw: str) -> str | None:
    """Normalize URL scheme, punycode host, and path."""
    cleaned = raw.strip().rstrip(".,;:!?)\"'")
    if not cleaned.lower().startswith(("http://", "https://")):
        return None
    parts = urlsplit(cleaned)
    if not parts.hostname:
        return None
    raw_host = parts.hostname.lower()
    if is_synthetic_range_enabled():
        if cleaned in _SYNTHETIC_RANGE_URLS:
            return cleaned
        if raw_host in _SYNTHETIC_FIXTURE_HOSTS and not parts.username and not parts.password:
            netloc = f"{raw_host}:{parts.port}" if parts.port else raw_host
            path = parts.path or "/"
            return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))
    if raw_host.isascii() and "xn--" not in raw_host:
        host = raw_host
    else:
        try:
            host = idna.encode(raw_host, uts46=True).decode("ascii").lower()
        except idna.IDNAError:
            return None
    ext = _PSL_EXTRACTOR(host)
    if not ext.domain or not ext.suffix:
        return None
    netloc = f"{host}:{parts.port}" if parts.port else host
    path = parts.path or "/"
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))


def canonicalize_ip(raw: str) -> str | None:
    """Validate public IPv4/IPv6, filtering private/loopback/bogon ranges."""
    cleaned = raw.strip().strip("[]")
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return None
    return str(ip_obj)


def canonicalize_email(raw: str) -> str | None:
    """Validate email syntax offline (zero DNS lookups)."""
    cleaned = raw.strip().rstrip(".,;:!?)\"'")
    if is_synthetic_fixture_email(cleaned):
        return cleaned.lower()
    try:
        info = validate_email(cleaned, check_deliverability=False)
    except EmailNotValidError:
        return None
    return info.normalized.lower()


@lru_cache(maxsize=8192)
def canonicalize_phone(raw: str, default_region: str = "IN") -> str | None:
    """Normalize phone number to E.164 (India +91 default)."""
    cleaned = re.sub(r"[^\d+]", "", raw.strip())
    if len(cleaned) < 10:
        return None
    try:
        parsed = phonenumbers.parse(cleaned, default_region)
    except phonenumbers.NumberParseException:
        return None
    if not phonenumbers.is_valid_number(parsed):
        return None
    return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)


def canonicalize_upi_vpa(raw: str, psp_handles: frozenset[str] | None = None) -> str | None:
    """Validate UPI VPA against configured PSP handles."""
    cleaned = raw.strip().lower().rstrip(".,;:!?)\"'")
    match = _UPI_RE.match(cleaned)
    if not match:
        return None
    handle = match.group(2)
    allowed = psp_handles if psp_handles is not None else load_psp_handles()
    if handle not in allowed:
        return None
    return cleaned


@lru_cache(maxsize=4096)
def canonicalize_ifsc(raw: str) -> str | None:
    """Validate IFSC syntax and bank prefix against bundled offline RBI/Razorpay dataset."""
    cleaned = raw.strip().upper()
    if not _IFSC_RE.match(cleaned):
        return None
    if cleaned[:4] not in load_ifsc_bank_prefixes():
        return None
    return cleaned


def canonicalize_bank_account(raw: str) -> str | None:
    """Validate 9-18 digit bank account number."""
    cleaned = re.sub(r"[\s-]", "", raw.strip())
    return cleaned if _BANK_ACCT_RE.match(cleaned) else None


def canonicalize_app_package(raw: str) -> str | None:
    """Validate Android package identifier or APK reference."""
    cleaned = raw.strip().lower()
    if "play.google.com" in cleaned and "id=" in cleaned:
        qs = parse_qs(urlsplit(cleaned).query)
        pkg = (qs.get("id") or [""])[0].strip().lower()
        return pkg if _APP_PKG_RE.match(pkg) else None
    if cleaned.endswith(".apk"):
        return cleaned.rsplit("/", 1)[-1]
    return cleaned if _APP_PKG_RE.match(cleaned) else None


def canonicalize_indicator(
    indicator_type: IndicatorType,
    raw_value: str,
    *,
    psp_handles: frozenset[str] | None = None,
) -> str | None:
    """Dispatch canonicalisation & strict validation for any of the 18 indicator types."""
    val = raw_value.strip()
    if not val:
        return None

    match indicator_type:
        case IndicatorType.URL:
            return canonicalize_url(val)
        case IndicatorType.DOMAIN:
            return canonicalize_domain(val)
        case IndicatorType.IP:
            return canonicalize_ip(val)
        case IndicatorType.EMAIL:
            return canonicalize_email(val)
        case IndicatorType.PHONE:
            return canonicalize_phone(val)
        case IndicatorType.UPI_VPA:
            return canonicalize_upi_vpa(val, psp_handles=psp_handles)
        case IndicatorType.BANK_ACCOUNT:
            return canonicalize_bank_account(val)
        case IndicatorType.IFSC:
            return canonicalize_ifsc(val)
        case IndicatorType.CRYPTO_ADDRESS:
            return canonicalize_crypto(val)
        case IndicatorType.TELEGRAM:
            handle = re.sub(r"^(https?://)?(t\.me|telegram\.me)/", "", val, flags=re.I)
            handle = handle.lstrip("@").split("/", 1)[0].split("?", 1)[0].lower()
            return f"t.me/{handle}" if re.match(r"^[a-z0-9_]{4,64}$", handle) else None
        case IndicatorType.WHATSAPP:
            digits = re.sub(r"[^\d]", "", val)
            if len(digits) >= 10:
                phone = canonicalize_phone(digits)
                return f"wa.me/{phone.lstrip('+')}" if phone else None
            if "chat.whatsapp.com/" in val.lower():
                code = val.rstrip("/").rsplit("/", 1)[-1]
                return f"chat.whatsapp.com/{code}" if len(code) >= 8 else None
            return None
        case IndicatorType.INSTAGRAM:
            handle = re.sub(r"^(https?://)?(www\.)?instagram\.com/", "", val, flags=re.I)
            handle = handle.lstrip("@").split("/", 1)[0].split("?", 1)[0].lower()
            return f"instagram.com/{handle}" if re.match(r"^[a-z0-9._]{2,64}$", handle) else None
        case IndicatorType.FACEBOOK:
            handle = re.sub(r"^(https?://)?(www\.)?(facebook|fb)\.com/", "", val, flags=re.I)
            handle = handle.split("?", 1)[0].strip("/").lower()
            return f"facebook.com/{handle}" if handle else None
        case IndicatorType.X_HANDLE:
            handle = re.sub(r"^(https?://)?(www\.)?(x|twitter)\.com/", "", val, flags=re.I)
            handle = handle.lstrip("@").split("/", 1)[0].split("?", 1)[0].lower()
            return f"x.com/{handle}" if re.match(r"^[a-z0-9_]{1,50}$", handle) else None
        case IndicatorType.YOUTUBE:
            cleaned = re.sub(r"^(https?://)?(www\.)?", "", val, flags=re.I).split("?", 1)[0]
            return cleaned.rstrip("/").lower() if cleaned else None
        case IndicatorType.PAYMENT_LINK:
            if val.lower().startswith("upi://"):
                return val
            return canonicalize_url(val if "://" in val else f"https://{val}")
        case IndicatorType.APP_PACKAGE:
            return canonicalize_app_package(val)
        case IndicatorType.OTHER:
            return val.lower()
