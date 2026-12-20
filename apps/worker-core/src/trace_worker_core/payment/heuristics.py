"""Personal-name heuristics & payee consistency checks (PAY-8, P02-P04, P14)."""

from __future__ import annotations

import re

_CORPORATE_TOKENS = frozenset(
    {
        "pvt",
        "ltd",
        "limited",
        "llp",
        "inc",
        "corp",
        "corporation",
        "company",
        "co",
        "bank",
        "trust",
        "foundation",
        "ministry",
        "government",
        "govt",
        "mission",
        "yojana",
        "portal",
        "authority",
        "department",
        "board",
        "services",
        "enterprises",
        "solutions",
        "technologies",
        "trading",
        "capital",
        "wealth",
        "finance",
        "pay",
        "payments",
        "store",
        "mart",
        "club",
        "desk",
    }
)

_PERSON_STOPWORDS = frozenset(
    {
        "savings",
        "current",
        "personal",
        "account",
        "holder",
        "name",
        "ifsc",
        "branch",
        "upi",
        "pay",
        "verified",
    }
)


def looks_like_personal_name(name: str | None) -> bool:
    """Return True when a beneficiary name appears to be an individual rather than an entity."""
    if not name or not name.strip():
        return False
    tokens = [t.lower() for t in re.findall(r"[A-Za-z]+", name)]
    if not tokens or any(t in _CORPORATE_TOKENS for t in tokens):
        return False
    meaningful = [t for t in tokens if t not in _PERSON_STOPWORDS]
    # 1..4 alpha words with no corporate/government suffix strongly indicates an individual name
    return 1 <= len(meaningful) <= 4 and all(len(t) <= 20 for t in meaningful)


def vpa_inconsistent_with_entity(vpa: str, claimed_entity: str | None) -> bool:
    """Detect UPI ID whose local part or personal handle diverges from claimed brand/org."""
    if not vpa or "@" not in vpa or not claimed_entity:
        return False
    local = re.sub(r"[^a-z]", "", vpa.split("@", 1)[0].lower())
    entity_words = [
        w.lower()
        for w in re.findall(r"[A-Za-z]{3,}", claimed_entity)
        if w.lower() not in _CORPORATE_TOKENS
    ]
    if not entity_words:
        return False
    return not any(w in local for w in entity_words)


def entity_mismatch(beneficiary_name: str | None, claimed_entity: str | None) -> bool:
    """Return True when a known payee differs from the claimed corporate/govt entity."""
    if not beneficiary_name or not claimed_entity:
        return False
    if looks_like_personal_name(beneficiary_name) and not looks_like_personal_name(claimed_entity):
        return True
    b_words = {
        w.lower()
        for w in re.findall(r"[A-Za-z]{3,}", beneficiary_name)
        if w.lower() not in _CORPORATE_TOKENS
    }
    e_words = {
        w.lower()
        for w in re.findall(r"[A-Za-z]{3,}", claimed_entity)
        if w.lower() not in _CORPORATE_TOKENS
    }
    if not b_words or not e_words:
        return False
    return len(b_words & e_words) == 0
