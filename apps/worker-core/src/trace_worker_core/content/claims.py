"""Hybrid keyword/Tanglish + optional LLM claim detector (CNT-1)."""

from __future__ import annotations

import contextlib
import json
import re
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from trace_extract.normalizer import transliterate_tanglish

from trace_agents import LLMClientProtocol

_UNREALISTIC_RE = re.compile(
    r"(guaranteed\s+(?:\d+%|\s*returns|\s*profit|\s*income)|double\s+(?:your\s+)?(?:money|capital)|"
    r"\b(?:200|300|500)%\s*(?:return|profit|bonus)|zero\s*risk|sebi[-\s]*exempt|"
    r"earn\s+rs\.?\s*\d{4,}/(?:day|week|month)|no\s+interview\s+required|"
    r"zero\s*cibil|guaranteed\s+(?:job|loan|approval)|labam|uttaravatham|உத்தரவாத)",
    re.IGNORECASE,
)
_URGENCY_RE = re.compile(
    r"(urgent|immediately|closing\s+in|within\s+\d+\s*(?:min|hour|hr)|limited\s+slots|"
    r"mandatory\s+(?:security|kyc)\s+update|account\s+suspended|lock\s+\d+%\s+bonus|"
    r"udane|avasaram|அவசர)",
    re.IGNORECASE,
)
_GOVT_IDENTITY_RE = re.compile(
    r"(\bpm\s+(?:digital|yojana|kisan|mudra|grant|scheme)|government\s+of\s+india|"
    r"ministry\s+of|direct\s+benefit\s+transfer|welfare\s+(?:grant|subsidy|portal)|"
    r"ration\s+card|aadhaar\s+verification|rbi\s+(?:approved|desk)|tamil\s+nadu\s+govt)",
    re.IGNORECASE,
)
_BANK_IDENTITY_RE = re.compile(
    r"(state\s+bank(?:\s+of\s+india)?|\bsbi\b|\byono\b|\bhdfc\b|\bicici\b|\baxis\s*bank\b|"
    r"\bpnb\b|\biob\b|\bindian\s+bank\b|rbi\s+helpline)",
    re.IGNORECASE,
)
_SENSITIVE_INPUT_RE = re.compile(
    r"(aadhaar|aadhar|\bpan\s*(?:number|card)\b|mobile\s*otp|\botp\b|\bcvv\b|"
    r"card\s*number|ration\s+card|voucher\s*pin|claim\s*code)",
    re.IGNORECASE,
)
_FAKE_SUPPORT_RE = re.compile(
    r"(24x7\s+(?:toll[-\s]*free\s+)?helpline|customer\s+care\s+helpline|"
    r"whatsapp\s+(?:kyc\s+)?desk|anydesk|quicksupport|teamviewer|senior\s+relationship\s+officer|"
    r"t\.me/[a-z0-9_]+|wa\.me/\d+)",
    re.IGNORECASE,
)
_LOGIN_CRED_RE = re.compile(
    r"(member\s+(?:sign\s*in|authentication)|kyc\s+unblock|log\s*in\s+to\s+continue|"
    r"verify\s+your\s+account\s+password)",
    re.IGNORECASE,
)


class LLMClaimFlags(BaseModel):
    model_config = ConfigDict(extra="forbid")

    unrealistic_offers: bool = False
    urgent_demands: bool = False
    fake_govt_or_institutional_identity: bool = False
    sensitive_data_requested: bool = False
    fake_support_contact: bool = False
    credential_harvesting: bool = False
    claimed_entity: str | None = None
    rationales: list[str] = Field(default_factory=list)


@dataclass(frozen=True)
class ClaimDetectionResult:
    unrealistic_offers: bool
    urgent_demands: bool
    fake_govt_or_institutional_identity: bool
    sensitive_data_requested: bool
    fake_support_contact: bool
    credential_harvesting: bool
    misleading_claims: bool
    high_risk_keywords: bool
    claimed_entity: str | None
    claimed_brand_category: str | None
    matched_claims: tuple[str, ...]


async def detect_claims(
    *,
    visible_text: str,
    dom_html: str = "",
    title: str = "",
    page_flags: dict[str, Any] | None = None,
    llm_client: LLMClientProtocol | None = None,
) -> ClaimDetectionResult:
    """Detect deceptive claims using deterministic English/Tanglish rules + optional LLM."""
    flags = page_flags or {}
    combined = "\n".join(filter(None, [title, visible_text, dom_html]))
    tanglish_norm = transliterate_tanglish(combined)
    search_space = f"{combined}\n{tanglish_norm}"

    matched: list[str] = []

    def _hit(label: str, pattern: re.Pattern[str]) -> bool:
        m = pattern.search(search_space)
        if m:
            matched.append(f"{label}: {m.group(0)[:64]}")
            return True
        return False

    unrealistic = _hit("unrealistic_offers", _UNREALISTIC_RE)
    urgent = _hit("urgent_demands", _URGENCY_RE)
    govt_claim = _hit("govt_identity", _GOVT_IDENTITY_RE)
    bank_claim = _hit("bank_identity", _BANK_IDENTITY_RE)
    sensitive = (
        _hit("sensitive_data", _SENSITIVE_INPUT_RE)
        or bool(flags.get("has_aadhaar_field"))
        or bool(flags.get("has_pan_field"))
        or bool(flags.get("has_otp_field"))
        or bool(flags.get("has_card_or_voucher_field"))
    )
    support = _hit("fake_support", _FAKE_SUPPORT_RE)
    cred_harvest = _hit("credential_harvesting", _LOGIN_CRED_RE) or bool(
        flags.get("has_password_field")
    )

    claimed_entity: str | None = None
    claimed_category: str | None = None
    if govt_claim:
        m = _GOVT_IDENTITY_RE.search(search_space)
        claimed_entity = m.group(0).strip() if m else "Government Scheme"
        claimed_category = "government"
    elif bank_claim:
        m = _BANK_IDENTITY_RE.search(search_space)
        claimed_entity = m.group(0).strip() if m else "Bank Institution"
        claimed_category = "bank"
    elif title.strip():
        claimed_entity = title.strip()[:120]

    if llm_client is not None and visible_text.strip():
        with contextlib.suppress(Exception):
            resp = await llm_client.generate_json(
                system_prompt=(
                    "Classify fraud claim signals in the webpage excerpt and return JSON only."
                ),
                user_prompt=json.dumps({"title": title, "text": visible_text[:2000]}),
                json_schema=LLMClaimFlags.model_json_schema(),
                schema_name="llm_claim_flags",
            )
            llm_out = LLMClaimFlags.model_validate_json(resp.content)
            unrealistic = unrealistic or llm_out.unrealistic_offers
            urgent = urgent or llm_out.urgent_demands
            govt_claim = govt_claim or llm_out.fake_govt_or_institutional_identity
            sensitive = sensitive or llm_out.sensitive_data_requested
            support = support or llm_out.fake_support_contact
            cred_harvest = cred_harvest or llm_out.credential_harvesting
            if not claimed_entity and llm_out.claimed_entity:
                claimed_entity = llm_out.claimed_entity

    fake_institutional = bool(govt_claim or bank_claim)
    misleading = bool(unrealistic or urgent or fake_institutional or support)
    high_risk = bool(unrealistic or urgent or fake_institutional or sensitive or cred_harvest)

    return ClaimDetectionResult(
        unrealistic_offers=unrealistic,
        urgent_demands=urgent,
        fake_govt_or_institutional_identity=fake_institutional,
        sensitive_data_requested=sensitive,
        fake_support_contact=support,
        credential_harvesting=cred_harvest,
        misleading_claims=misleading,
        high_risk_keywords=high_risk,
        claimed_entity=claimed_entity,
        claimed_brand_category=claimed_category,
        matched_claims=tuple(matched),
    )
