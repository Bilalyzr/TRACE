"""VPA handle -> PSP/bank mapping & IFSC directory lookup (PAY-4)."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml
from trace_extract.validators import canonicalize_ifsc, load_ifsc_bank_prefixes


@dataclass(frozen=True)
class VPAMapping:
    vpa: str
    handle: str
    psp_app: str
    bank_name: str
    known_handle: bool


@dataclass(frozen=True)
class IFSCDetail:
    ifsc: str
    valid: bool
    bank_code: str
    bank_name: str


@lru_cache(maxsize=4)
def load_psp_directory(config_path: str | None = None) -> dict[str, tuple[str, str]]:
    candidates = [
        Path(config_path) if config_path else None,
        Path("config/psp_handles.yaml"),
        Path(__file__).resolve().parents[5] / "config" / "psp_handles.yaml",
    ]
    for path in candidates:
        if path is not None and path.exists():
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            raw = data.get("psp_directory", {})
            if isinstance(raw, dict) and raw:
                out: dict[str, tuple[str, str]] = {}
                for k, v in raw.items():
                    if isinstance(v, dict):
                        out[str(k).strip().lower()] = (
                            str(v.get("app", "Unknown PSP")),
                            str(v.get("bank", "Unknown Bank")),
                        )
                return out
    return {
        "okicici": ("Google Pay", "ICICI Bank"),
        "okaxis": ("Google Pay", "Axis Bank"),
        "okhdfcbank": ("Google Pay", "HDFC Bank"),
        "oksbi": ("Google Pay", "State Bank of India"),
        "ybl": ("PhonePe", "Yes Bank"),
        "ibl": ("PhonePe", "ICICI Bank"),
        "axl": ("PhonePe", "Axis Bank"),
        "paytm": ("Paytm", "Paytm Payments Bank / Partner Banks"),
    }


def map_vpa_to_psp(vpa: str, *, config_path: str | None = None) -> VPAMapping:
    """Resolve a UPI VPA handle to its NPCI PSP app and sponsor bank (PAY-4)."""
    norm = vpa.strip().lower()
    handle = norm.split("@", 1)[1] if "@" in norm else ""
    directory = load_psp_directory(config_path)
    if handle in directory:
        app_name, bank_name = directory[handle]
        return VPAMapping(
            vpa=norm,
            handle=handle,
            psp_app=app_name,
            bank_name=bank_name,
            known_handle=True,
        )
    return VPAMapping(
        vpa=norm,
        handle=handle,
        psp_app="Unverified PSP",
        bank_name="Unknown Bank",
        known_handle=False,
    )


def validate_and_enrich_ifsc(ifsc: str) -> IFSCDetail:
    """Validate IFSC format & resolve issuing bank via bundled razorpay/ifsc dataset."""
    canonical = canonicalize_ifsc(ifsc)
    code = canonical or ifsc.strip().upper()
    prefixes = load_ifsc_bank_prefixes()
    bank_code = code[:4] if len(code) >= 4 else ""
    valid = canonical is not None
    bank_name = prefixes.get(bank_code, "Unknown Bank") if valid else "Invalid IFSC"
    return IFSCDetail(ifsc=code, valid=valid, bank_code=bank_code, bank_name=bank_name)
