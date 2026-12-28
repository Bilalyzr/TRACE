"""Unit and Hypothesis property tests for libs/trace_extract."""

from __future__ import annotations

import string
import sys

from hypothesis import given, settings
from hypothesis import strategies as st

from trace_domain import IndicatorType
from trace_extract import (
    LookalikeEngine,
    canonicalize_indicator,
    detect_narrative_language,
    extract_indicators,
    inspect_homoglyphs,
    is_valid_btc_bech32,
    is_valid_eth_eip55,
    normalize_text,
    transliterate_tanglish,
)


@given(st.text(alphabet=string.printable + "௦௧௨௩௪௫௬௭௮௯\u200b\u200c\ufeff", max_size=250))
@settings(max_examples=80)
def test_normalizer_idempotence(raw: str) -> None:
    once = normalize_text(raw)
    twice = normalize_text(once)
    assert once == twice


@given(
    st.sampled_from(
        ["sub.sbi.co.in", "HTTP://WWW.HDFCBANK.COM/login", "apex-trade.top", "tn.gov.in"]
    )
)
@settings(deadline=None)
def test_domain_canonicalization_idempotence(raw: str) -> None:
    c1 = canonicalize_indicator(IndicatorType.DOMAIN, raw)
    assert c1 is not None
    c2 = canonicalize_indicator(IndicatorType.DOMAIN, c1)
    assert c1 == c2


@given(st.from_regex(r"[6-9]\d{9}", fullmatch=True))
@settings(max_examples=40, deadline=None)
def test_indian_phone_e164_roundtrip(digits: str) -> None:
    e164 = canonicalize_indicator(IndicatorType.PHONE, digits)
    assert e164 is not None and e164.startswith("+91")
    assert canonicalize_indicator(IndicatorType.PHONE, e164) == e164


def test_deobfuscation_tamil_numerals_and_tanglish() -> None:
    obf = "hxxps://sbi-kyc[.]xyz email info[@]fake-bank(dot)top num ௯௮௭௬௫௪௩௨௧௦\u200b"
    norm = normalize_text(obf)
    assert "https://sbi-kyc.xyz" in norm
    assert "info@fake-bank.top" in norm
    assert "9876543210" in norm
    assert "\u200b" not in norm

    tang = transliterate_tanglish("kadan kidaikkum endru panam mosadi")
    assert "[loan]" in tang and "[money]" in tang and "[fraud]" in tang


def test_language_detection_tags() -> None:
    assert detect_narrative_language("Victim lost money on fake trading portal.") == "english"
    assert detect_narrative_language("இந்த இணையதளம் பணம் மோசடி செய்தது.") == "tamil"
    assert detect_narrative_language("இந்த இணையதளம் fake trading portal மூலம் மோசடி.") == "mixed"
    assert detect_narrative_language("kadan panam mosadi") == "mixed"


def test_all_18_indicator_types_and_validators() -> None:
    text = (
        "URL hxxps://evil-phish[.]top/login?a=1 IP 45.33.32.156 private 10.0.0.1 "
        "Email support@evil-phish.top Phone +91 9 8 7 6 5 4 3 2 1 "
        "UPI ramesh99@okicici Bank a/c 30981234567890 IFSC SBIN0001234 "
        "BTC 195rBRDQpKXp4nxRXSbDe1fGTTHRhRqJNo ETH 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed "
        "TRC20 TGEJrm7CGCH1qNWpZJiPDi8RcbLFytoGa2 "
        "TG https://t.me/apextrade99 WA https://wa.me/919876543210 "
        "IG instagram.com/fakebank99 FB facebook.com/fakebank99 X x.com/fakebank99 "
        "YT youtube.com/@fakebank99 Pay rzp.io/l/pay123 "
        "App https://play.google.com/store/apps/details?id=com.fake.loanapp"
    )
    # Warm up lazy PSL/phonenumbers/lingua caches once, then verify < 50ms/complaint latency
    extract_indicators(text)
    res = extract_indicators(text)
    if sys.gettrace() is None:
        assert res.duration_ms < 50.0
    by_type = {i.indicator_type: i.canonical_value for i in res.indicators}

    assert IndicatorType.URL in by_type
    assert by_type[IndicatorType.DOMAIN] in {"evil-phish.top", "rzp.io", "google.com"}
    assert by_type[IndicatorType.IP] == "45.33.32.156"
    assert by_type[IndicatorType.EMAIL] == "support@evil-phish.top"
    assert by_type[IndicatorType.PHONE] == "+919876543210"
    assert by_type[IndicatorType.UPI_VPA] == "ramesh99@okicici"
    assert by_type[IndicatorType.BANK_ACCOUNT] == "30981234567890"
    assert by_type[IndicatorType.IFSC] == "SBIN0001234"
    assert IndicatorType.CRYPTO_ADDRESS in by_type
    assert by_type[IndicatorType.TELEGRAM] == "t.me/apextrade99"
    assert by_type[IndicatorType.WHATSAPP] == "wa.me/919876543210"
    assert by_type[IndicatorType.INSTAGRAM] == "instagram.com/fakebank99"
    assert by_type[IndicatorType.FACEBOOK] == "facebook.com/fakebank99"
    assert by_type[IndicatorType.X_HANDLE] == "x.com/fakebank99"
    assert by_type[IndicatorType.YOUTUBE] == "youtube.com/@fakebank99"
    assert IndicatorType.PAYMENT_LINK in by_type
    assert by_type[IndicatorType.APP_PACKAGE] == "com.fake.loanapp"

    # Invalid private IP, bad ETH EIP-55 case, invalid IFSC, invalid UPI handle must be rejected
    assert canonicalize_indicator(IndicatorType.IP, "192.168.1.1") is None
    assert not is_valid_eth_eip55("0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    assert is_valid_eth_eip55("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    assert is_valid_btc_bech32("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    assert canonicalize_indicator(IndicatorType.IFSC, "ZZZZ0000123") is None
    assert canonicalize_indicator(IndicatorType.UPI_VPA, "user@unknownpsp") is None
    assert canonicalize_indicator(IndicatorType.OTHER, "CustomToken") == "customtoken"


def test_lookalike_tld_typo_and_homoglyph_detection() -> None:
    engine = LookalikeEngine()

    tld_hits = engine.check_domain("sbi.xyz")
    assert any("tld_variation" in m.signals and m.target_domain == "sbi.co.in" for m in tld_hits)

    typo_hits = engine.check_domain("hdfcbnak.com")
    assert any(m.target_domain == "hdfcbank.com" for m in typo_hits)

    # Cyrillic U+0430 homoglyph in hdfcbank.com
    homo = inspect_homoglyphs("hdfcb\u0430nk.com")
    assert homo.is_confusable
    assert homo.skeleton == "hdfcbank.com"
    homo_hits = engine.check_domain("hdfcb\u0430nk.com")
    assert any("homoglyph_idn" in m.signals for m in homo_hits)

    # Punycode IDN check
    puny = inspect_homoglyphs("xn--hdfcbnk-97a.com")
    assert puny.is_confusable

    perms = engine.generate_watchlist_permutations(max_per_brand=20)
    assert "sbi.co.in" in perms and len(perms["sbi.co.in"]) > 0
