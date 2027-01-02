"""Phase 12 (P1.1 / 12.1-12.6): Intake, Multilingual Extraction, Attribution & Registry."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import os
import time
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
import xlsxwriter
import yaml
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from trace_api.auth import JWKSCache, get_jwks_cache
from trace_api.config import get_settings
from trace_api.db.models import Complaint, Indicator, Mention
from trace_api.main import app
from trace_api.routes.mentions import get_attribution_agent
from trace_worker_core import (
    load_mapping_profiles,
    match_mapping_profile,
    poll_watch_folder_once,
    prepare_ingest_batch,
)
from trace_worker_core.ingest import format_rejection_report_csv

from trace_agents import AgentRuntime, ExtractionAttributionAgent, LLMResponse, TraceLogger
from trace_domain import IndicatorType, RegistryStatus
from trace_evidence import WORMStore
from trace_extract import canonicalize_indicator, extract_indicators, inspect_homoglyphs

_MANIFEST_PATH = Path(__file__).resolve().parents[3] / "eval" / "fixtures" / "syn001_manifest.yaml"


def _load_manifest() -> dict[str, Any]:
    return dict(yaml.safe_load(_MANIFEST_PATH.read_text(encoding="utf-8")) or {})


def _build_csv(rows: list[list[str]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerows(rows)
    return buf.getvalue().encode("utf-8")


def _build_xlsx(rows: list[list[str]], *, sheet_name: str = "Complaints") -> bytes:
    buf = io.BytesIO()
    wb = xlsxwriter.Workbook(buf, {"in_memory": True})
    ws = wb.add_worksheet(sheet_name)
    for idx, r in enumerate(rows):
        ws.write_row(idx, 0, r)
    wb.close()
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Pure unit tests (no DB required)
# ---------------------------------------------------------------------------


def test_production_rejects_synthetic_fixture_tokens_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Strict production safety: .test and @demo rejected unless TRACE_SYNTHETIC_RANGE=1."""
    monkeypatch.delenv("TRACE_SYNTHETIC_RANGE", raising=False)
    assert canonicalize_indicator(IndicatorType.URL, "http://trace-fixture.test/job") is None
    assert canonicalize_indicator(IndicatorType.DOMAIN, "trace-fixture.test") is None
    assert canonicalize_indicator(IndicatorType.EMAIL, "victim@demo") is None
    assert canonicalize_indicator(IndicatorType.EMAIL, "reported@demo") is None


def test_up01_up02_csv_and_xlsx_syn001_syn002_equivalence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sec 6.2 (UP-01/UP-02): CSV & XLSX import SYN-001/SYN-002 equivalently with lineage."""
    monkeypatch.setenv("TRACE_SYNTHETIC_RANGE", "1")
    manifest = _load_manifest()
    syn1 = manifest["syn_001"]
    syn2 = manifest["syn_002"]

    headers = [
        "Complaint ID",
        "Crime Additional Information",
        "Suspect Details",
        "Complainant Email",
        "District",
    ]
    rows = [
        headers,
        [
            syn1["complaint_id"],
            syn1["languages"]["english_narrative"],
            f"{syn1['submitted_url']}, reported@demo",
            "victim@demo",
            "chennai",
        ],
        [
            syn2["complaint_id"],
            syn2["narrative"],
            f"{syn2['submitted_url']}, reported@demo",
            "victim@demo",
            "chennai",
        ],
        ["MALFORMED-1", "", "http://trace-fixture.test/bad", "victim@demo", "chennai"],
        ["", "Missing complaint ID narrative http://trace-fixture.test/job", "", "", "chennai"],
    ]

    worm = WORMStore(tmp_path / "worm")
    csv_prep = prepare_ingest_batch(
        _build_csv(rows), filename="syn.csv", worm_store=worm, schema_confirmed=True
    )
    xlsx_prep = prepare_ingest_batch(
        _build_xlsx(rows, sheet_name="NCRP"),
        filename="syn.xlsx",
        worm_store=worm,
        schema_confirmed=True,
    )

    assert len(csv_prep.valid_rows) == 2
    assert len(xlsx_prep.valid_rows) == 2
    assert len(csv_prep.rejections) == 2
    assert len(xlsx_prep.rejections) == 2

    # Rejection rows report exact 1-indexed Excel row numbers and reasons
    assert [(r.row_number, r.complaint_id) for r in csv_prep.rejections] == [
        (4, "MALFORMED-1"),
        (5, ""),
    ]
    assert [(r.row_number, r.complaint_id) for r in xlsx_prep.rejections] == [
        (4, "MALFORMED-1"),
        (5, ""),
    ]
    rej_csv = format_rejection_report_csv(xlsx_prep.rejections)
    assert "MALFORMED-1" in rej_csv and "narrative" in rej_csv and "complaint_id" in rej_csv

    # Equivalent parsed records across CSV and XLSX
    for c_row, x_row in zip(csv_prep.valid_rows, xlsx_prep.valid_rows, strict=True):
        assert c_row.ncrp_id == x_row.ncrp_id
        assert c_row.content_sha256 == x_row.content_sha256
        assert c_row.source_row_number == x_row.source_row_number
        assert c_row.language == x_row.language == "english"
        c_ind = {(i.indicator_type, i.canonical_value) for i in c_row.extracted_indicators}
        x_ind = {(i.indicator_type, i.canonical_value) for i in x_row.extracted_indicators}
        assert c_ind == x_ind
        # victim@demo must be redacted, encrypted, and never promoted to extracted_indicators
        assert "victim@demo" not in {v for _, v in c_ind}
        assert "victim@demo" not in c_row.narrative
        assert "reported@demo" in {v for _, v in c_ind}
        # Lineage points at raw immutable SHA-256
        assert c_row.file_sha256 == csv_prep.stored_evidence.sha256
        assert x_row.file_sha256 == xlsx_prep.stored_evidence.sha256
        assert x_row.source_sheet == "NCRP"

    # Legitimate reference (https://cybercrime.gov.in) stays platform_reference (not suspect)
    syn1_row = csv_prep.valid_rows[0]
    syn1_suspect = {i.canonical_value for i in syn1_row.extracted_indicators}
    assert "https://cybercrime.gov.in" not in syn1_suspect
    assert "cybercrime.gov.in" not in syn1_suspect
    ref_roles = {
        rm.mention_role for rm in syn1_row.review_mentions if "cybercrime.gov.in" in rm.raw_value
    }
    assert ref_roles == {"platform_reference"}
    vic_roles = {
        (rm.mention_role, rm.is_victim_pii, rm.context_snippet)
        for rm in syn1_row.review_mentions
        if rm.canonical_value == "victim@demo"
    }
    assert vic_roles == {("victim", True, "[VICTIM_PII_ENCRYPTED]")}


def test_in01_multilingual_18_types_and_narrative_only_payments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sec 6.3 (IN-01): EN/TA/mixed extraction, all 18 B(b) types, narrative-only payments."""
    monkeypatch.setenv("TRACE_SYNTHETIC_RANGE", "1")
    manifest = _load_manifest()
    langs = manifest["syn_001"]["languages"]

    for key, expected_lang in (
        ("english_narrative", "english"),
        ("tamil_narrative", "tamil"),
        ("mixed_narrative", "mixed"),
    ):
        res = extract_indicators(langs[key])
        assert res.language == expected_lang
        for item in res.indicators:
            assert item.span_start is not None and item.span_end is not None
            assert langs[key][item.span_start : item.span_end] == item.raw_value
        vals = {i.canonical_value for i in res.indicators}
        assert "http://trace-fixture.test/job" in vals
        assert "reported@demo" in vals
        assert "victim@demo" in vals  # extracted for attribution layer; segregated at ingest/agent

    # Tamil numeral normalization + Tanglish
    ta_num = extract_indicators("கணக்கு எண் ௧௨௩௪௫௬௭௮௯௦௧௨ தொடர்பு ௯௮௭௬௫௪௩௨௧௦")
    assert {(i.indicator_type, i.canonical_value) for i in ta_num.indicators} >= {
        (IndicatorType.BANK_ACCOUNT, "123456789012"),
        (IndicatorType.PHONE, "+919876543210"),
    }

    # All 18 B(b) indicator families
    rich = (
        "URL hxxps://evil-phish[.]top/pay IP 45.33.32.156 "
        "Email support@evil-phish.top Phone +91 9876543210 "
        "UPI mule99@okicici Bank a/c 30981234567890 IFSC SBIN0001234 "
        "ETH 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed "
        "Telegram: @apextrade99 WhatsApp: +919876543210 "
        "Instagram: @fakebank99 Facebook: fakebankpage "
        "Twitter: @fakebankx YouTube: @fakebankyt "
        "Pay https://rzp.io/l/pay123 App com.fake.loanapp.apk"
    )
    rich_res = extract_indicators(rich)
    found_types = {i.indicator_type for i in rich_res.indicators}
    expected_17 = {t for t in IndicatorType if t != IndicatorType.OTHER}
    assert found_types == expected_17
    assert canonicalize_indicator(IndicatorType.OTHER, "CustomRefToken") == "customreftoken"
    assert all(
        i.span_start is not None and i.span_end is not None and i.span_end > i.span_start
        for i in rich_res.indicators
    )

    # Narrative-only payment indicators with blank suspect_details are preserved in review_mentions
    narr_only_csv = _build_csv(
        [
            ["Complaint ID", "Crime Additional Information", "Suspect Details"],
            [
                "NARR-PAY-1",
                (
                    "Paid mule99@okicici a/c 30981234567890 IFSC SBIN0001234 "
                    "link https://rzp.io/l/abc123 "
                    "ETH 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
                ),
                "",
            ],
        ]
    )
    prep = prepare_ingest_batch(
        narr_only_csv,
        filename="narr_pay.csv",
        worm_store=WORMStore(tmp_path / "worm2"),
        schema_confirmed=True,
    )
    assert len(prep.valid_rows) == 1
    assert len(prep.rejections) == 0
    row = prep.valid_rows[0]
    # None of the unattributed payment identifiers are blindly promoted as suspect...
    promoted_types = {i.indicator_type for i in row.extracted_indicators}
    assert IndicatorType.UPI_VPA not in promoted_types
    assert IndicatorType.BANK_ACCOUNT not in promoted_types
    assert IndicatorType.IFSC not in promoted_types
    assert IndicatorType.CRYPTO_ADDRESS not in promoted_types
    assert IndicatorType.PAYMENT_LINK not in promoted_types
    # ...and NONE of them are silently dropped; all are preserved with spans for review!
    review_by_type = {rm.indicator_type: rm for rm in row.review_mentions}
    for req_t in ("upi_vpa", "bank_account", "ifsc", "crypto_address", "payment_link"):
        assert req_t in review_by_type, f"Missing preserved narrative-only {req_t}"
        rm = review_by_type[req_t]
        assert rm.mention_role == "unknown"
        assert rm.is_victim_pii is False
        assert rm.span_start is not None and rm.span_end is not None


def test_ncrp_profile_victim_payment_aliases_and_watcher_dedup(tmp_path: Path) -> None:
    """Victim payment columns bind without collisions; watcher never overwrites archived files."""
    profiles = load_mapping_profiles()
    headers = [
        "Complaint ID",
        "Crime Additional Information",
        "Suspect Details",
        "Incident Date",
        "Complainant Email",
        "Complainant Account",
        "Victim UPI ID",
    ]
    matched = match_mapping_profile(headers, profiles)
    assert matched.profile.profile_id == "ncrp_standard"
    assert matched.column_map["victim_email"] == "Complainant Email"
    assert matched.column_map["victim_account"] == "Complainant Account"
    assert matched.column_map["victim_upi"] == "Victim UPI ID"
    assert matched.column_map["reported_at"] == "Incident Date"

    watch_dir = tmp_path / "daily"
    watch_dir.mkdir()
    seen: list[str] = []

    async def _handler(path: Path, data: bytes) -> None:
        seen.append(data.decode("utf-8"))

    (watch_dir / "ncrp.csv").write_text("day1", encoding="utf-8")
    assert asyncio.run(poll_watch_folder_once(watch_dir, _handler)) == 1
    (watch_dir / "ncrp.csv").write_text("day2", encoding="utf-8")
    assert asyncio.run(poll_watch_folder_once(watch_dir, _handler)) == 1
    archived = list((watch_dir / "processed").glob("ncrp*.csv"))
    assert len(archived) == 2
    assert {p.read_text(encoding="utf-8") for p in archived} == {"day1", "day2"}


# ---------------------------------------------------------------------------
# Live disposable PostgreSQL + OPA integration test
# ---------------------------------------------------------------------------


class _StaticJWKS(JWKSCache):
    def __init__(self, pub: rsa.RSAPublicKey) -> None:
        super().__init__("http://unused.invalid/jwks")
        self._pub = pub

    async def get_signing_key(self, kid: str | None) -> rsa.RSAPublicKey:
        return self._pub


class _SynAttributionLLM:
    async def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any],
        schema_name: str = "structured_output",
        grammar: str | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        src = str(json.loads(user_prompt)["normalized_text"])
        mentions = []
        if "reported@demo" in src:
            i = src.index("reported@demo")
            mentions.append(
                {
                    "value": "reported@demo",
                    "type": "email",
                    "role": "suspect",
                    "span_start": i,
                    "span_end": i + len("reported@demo"),
                    "confidence": 0.95,
                    "rationale": "Contact email demanding payment",
                }
            )
        if "cybercrime.gov.in" in src:
            raw_ref = "https://cybercrime.gov.in"
            if raw_ref in src:
                j = src.index(raw_ref)
                mentions.append(
                    {
                        "value": raw_ref,
                        "type": "url",
                        "role": "platform_reference",
                        "span_start": j,
                        "span_end": j + len(raw_ref),
                        "confidence": 0.98,
                        "rationale": "Official portal reference",
                    }
                )
        return LLMResponse(
            content=json.dumps({"mentions": mentions}),
            tokens_in=100,
            tokens_out=60,
            latency_ms=2.0,
            model_version="phase12-mock",
            model_hash="0" * 64,
        )


def _tok(
    priv: rsa.RSAPrivateKey,
    *,
    sub: str,
    role: str,
    unit: str,
    district: str,
) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "sub": sub,
            "preferred_username": sub,
            "iss": get_settings().oidc_issuer,
            "aud": get_settings().oidc_audience,
            "iat": now,
            "auth_time": now,
            "exp": now + 600,
            "realm_access": {"roles": [role]},
            "unit": unit,
            "district": district,
        },
        priv,
        algorithm="RS256",
        headers={"kid": "p12-kid"},
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("isolated_database")
@pytest.mark.parametrize("language", ["english", "tamil", "mixed"])
@pytest.mark.parametrize("first", ["csv", "xlsx"])
async def test_phase12_live_intake_attribution_registry_and_cross_district_abac(
    monkeypatch: pytest.MonkeyPatch,
    language: str,
    first: str,
) -> None:
    """Live DB + OPA: UP-01/02, IN-01/02, GR-01 (6 statuses, distinct counts, ABAC)."""
    if os.environ.get("TRACE_RUN_INTEGRATION_TESTS") != "1":
        pytest.skip("Set TRACE_RUN_INTEGRATION_TESTS=1 against disposable stack")

    monkeypatch.setenv("TRACE_SYNTHETIC_RANGE", "1")
    manifest = _load_manifest()
    tag = uuid4().hex[:8]
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    eng = create_async_engine(get_settings().database_url, pool_pre_ping=True)
    sm = async_sessionmaker(eng, expire_on_commit=False)

    ch_tok = _tok(
        rsa_priv, sub=f"p12-ch-{tag}", role="analyst", unit="cyber-chennai", district="chennai"
    )
    md_tok = _tok(
        rsa_priv, sub=f"p12-md-{tag}", role="analyst", unit="cyber-madurai", district="madurai"
    )
    hq_tok = _tok(rsa_priv, sub=f"p12-hq-{tag}", role="supervisor", unit="hq", district="statewide")
    chennai_h = {"Authorization": f"Bearer {ch_tok}"}
    madurai_h = {"Authorization": f"Bearer {md_tok}"}
    hq_h = {"Authorization": f"Bearer {hq_tok}"}

    app.dependency_overrides[get_jwks_cache] = lambda: _StaticJWKS(rsa_priv.public_key())
    app.dependency_overrides[get_attribution_agent] = lambda: ExtractionAttributionAgent(
        runtime=AgentRuntime(llm_client=_SynAttributionLLM(), trace_logger=TraceLogger())
    )

    seeded_ind_ids: list[UUID] = []
    batch_ids: list[UUID] = []
    comp_ids: list[UUID] = []
    extra_ind_canons: list[str] = []

    try:
        ch_rows = [
            [
                "Complaint ID",
                "Crime Additional Information",
                "Suspect Details",
                "Complainant Email",
                "District",
            ],
            [
                f"P12-CH-SYN1-{tag}",
                manifest["syn_001"]["languages"][language + "_narrative"]
                + f" UPI narr{tag}@okicici",
                "http://trace-fixture.test/job, reported@demo",
                "victim@demo",
                "chennai",
            ],
            [
                f"P12-CH-SYN2-{tag}",
                manifest["syn_002"]["narrative"],
                "http://trace-unavailable.test/offer, reported@demo",
                "victim@demo",
                "chennai",
            ],
            [f"P12-CH-BAD-{tag}", "", "http://trace-fixture.test/bad", "", "chennai"],
        ]
        extra_ind_canons.extend(
            [
                "http://trace-fixture.test/job",
                "http://trace-unavailable.test/offer",
                "reported@demo",
                f"narr{tag}@okicici",
            ]
        )
        ch_rows.append(ch_rows[1].copy())
        uploads = {
            "xlsx": (
                "p12_ch.xlsx",
                _build_xlsx(ch_rows, sheet_name="P12CH"),
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            ),
            "csv": ("p12_ch.csv", _build_csv(ch_rows), "text/csv"),
        }

        # Seed Chennai-only indicator (Madurai has NO linked complaint -> must return 403)
        ch_only_canon = f"https://p12-ch-only-{tag}.example.in/pay"
        extra_ind_canons.append(ch_only_canon)
        ch_only_id = uuid4()
        seeded_ind_ids.append(ch_only_id)

        # Seed indicators covering remaining GR-01 registry statuses
        status_ids: dict[str, UUID] = {}
        async with sm() as sess:
            sess.add(
                Indicator(
                    id=ch_only_id,
                    indicator_type="url",
                    canonical_value=ch_only_canon,
                    registry_status=RegistryStatus.NEW.value,
                    unit="cyber-chennai",
                    district="chennai",
                )
            )
            for st in RegistryStatus:
                iid = uuid4()
                status_ids[st.value] = iid
                seeded_ind_ids.append(iid)
                canon = f"p12-{st.value.replace('_', '-')}-{tag}.example.in"
                extra_ind_canons.append(canon)
                sess.add(
                    Indicator(
                        id=iid,
                        indicator_type="domain",
                        canonical_value=canon,
                        registry_status=st.value,
                        is_whitelisted=(st == RegistryStatus.WHITELISTED_BENIGN),
                        unit="cyber-chennai",
                        district="chennai",
                    )
                )
            await sess.commit()

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # One duplicate within the first upload, then replay in the other format.
            r1 = await client.post(
                "/v1/ingest/batches",
                headers=chennai_h,
                files={"file": uploads[first]},
                data={"confirm_schema": "true"},
            )
            assert r1.status_code == 200, r1.text
            b1 = r1.json()
            batch_ids.append(UUID(b1["batch_id"]))
            assert b1["accepted_count"] == 2
            assert b1["rejected_count"] == 1
            assert b1["duplicate_count"] == 1

            # Rejection report includes exact row number 4 & malformed ID
            rej = await client.get(
                f"/v1/ingest/batches/{b1['batch_id']}/rejections", headers=chennai_h
            )
            assert rej.status_code == 200
            assert f"P12-CH-BAD-{tag}" in rej.text and ",4," in rej.text

            assert "narrative" in rej.text.lower()
            r2 = await client.post(
                "/v1/ingest/batches",
                headers=chennai_h,
                files={"file": uploads["csv" if first == "xlsx" else "xlsx"]},
                data={"confirm_schema": "true"},
            )
            assert r2.status_code == 200
            b2 = r2.json()
            batch_ids.append(UUID(b2["batch_id"]))
            assert b2["accepted_count"] == 0
            assert b2["duplicate_count"] == 3
            assert b2["rejected_count"] == 1

            # Verify Chennai complaints, mentions, victim segregation & distinct counts
            async with sm() as sess:
                c_rows = (
                    (
                        await sess.execute(
                            select(Complaint).where(
                                Complaint.ncrp_id.in_([f"P12-CH-SYN1-{tag}", f"P12-CH-SYN2-{tag}"])
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(c_rows) == 2
                comp_ids.extend(c.id for c in c_rows)
                syn1_c = next(c for c in c_rows if "SYN1" in c.ncrp_id)
                assert syn1_c.file_sha256 == b1["file_sha256"]
                assert syn1_c.source_sheet == ("P12CH" if first == "xlsx" else "csv")
                assert syn1_c.language == language
                assert "victim@demo" not in syn1_c.narrative_redacted
                assert syn1_c.source_row_number == 2

                # victim@demo must NEVER appear in indicator table
                vic_ind = (
                    await sess.execute(
                        select(Indicator).where(Indicator.canonical_value == "victim@demo")
                    )
                ).scalar_one_or_none()
                assert vic_ind is None

                rep_ind = (
                    await sess.execute(
                        select(Indicator).where(Indicator.canonical_value == "reported@demo")
                    )
                ).scalar_one()
                rep_ind_id = rep_ind.id
                assert rep_ind.complaint_count == 2
                assert rep_ind.registry_status == RegistryStatus.PREVIOUSLY_REPORTED.value

            # Re-running attribution agent must NOT overcount complaint_count
            attr = await client.post(f"/v1/complaints/{syn1_c.id}/attribute", headers=chennai_h)
            assert attr.status_code == 200, attr.text
            async with sm() as sess:
                rep_after = await sess.get(Indicator, rep_ind_id)
                assert rep_after is not None and rep_after.complaint_count == 2

            # Inspect mentions via GET /v1/complaints/{id}/mentions
            m_resp = await client.get(f"/v1/complaints/{syn1_c.id}/mentions", headers=chennai_h)
            assert m_resp.status_code == 200
            m_list = m_resp.json()["mentions"]
            assert any(
                m["is_victim_pii"] and m["context_snippet"] == "[VICTIM_PII_ENCRYPTED]"
                for m in m_list
            )
            if language == "english":
                assert any(m["mention_role"] == "platform_reference" for m in m_list)
            narr_upi_m = next(m for m in m_list if f"narr{tag}@okicici" in m["context_snippet"])
            token = f"narr{tag}@okicici"
            start = ch_rows[1][1].index(token)
            assert narr_upi_m["context_snippet"].endswith(f"@{start}:{start + len(token)}")
            assert narr_upi_m["mention_role"] == "unknown"
            assert narr_upi_m["needs_review"] is True
            assert narr_upi_m["indicator_id"] is None

            # Promote unknown narrative-only UPI -> suspect -> links indicator, count == 1
            p_sus = await client.patch(
                f"/v1/complaints/{syn1_c.id}/mentions",
                headers=chennai_h,
                json={
                    "corrections": [
                        {
                            "mention_id": narr_upi_m["id"],
                            "corrected_role": "suspect",
                            "corrected_type": "upi_vpa",
                            "notes": "Confirmed suspect UPI",
                        }
                    ]
                },
            )
            assert p_sus.status_code == 200
            async with sm() as sess:
                narr_ind = (
                    await sess.execute(
                        select(Indicator).where(Indicator.canonical_value == f"narr{tag}@okicici")
                    )
                ).scalar_one()
                assert narr_ind.complaint_count == 1
                extra_ind_canons.append(narr_ind.canonical_value)

            # Reclassify to victim -> severs indicator link, encrypts snippet, count == 0
            p_vic = await client.patch(
                f"/v1/complaints/{syn1_c.id}/mentions",
                headers=chennai_h,
                json={
                    "corrections": [
                        {
                            "mention_id": narr_upi_m["id"],
                            "corrected_role": "victim",
                            "notes": "Actually victim handle",
                        }
                    ]
                },
            )
            assert p_vic.status_code == 200
            async with sm() as sess:
                narr_ind2 = (
                    await sess.execute(
                        select(Indicator).where(Indicator.canonical_value == f"narr{tag}@okicici")
                    )
                ).scalar_one()
                assert narr_ind2.complaint_count == 0
                m_row = await sess.get(Mention, UUID(narr_upi_m["id"]))
                assert m_row is not None and m_row.indicator_id is None and m_row.is_victim_pii

            # 2. All 6 GR-01 registry statuses queryable
            assert len(status_ids) == 6
            for st in RegistryStatus:
                lst = await client.get(
                    f"/v1/indicators?registry_status={st.value}&q={tag}", headers=chennai_h
                )
                assert lst.status_code == 200
                assert all(row["registry_status"] == st.value for row in lst.json())
                assert any(row["id"] == str(status_ids[st.value]) for row in lst.json())

            # 3. Lookalike vs exact check (homoglyph & brand watchlist)
            lka = await client.post(
                "/v1/lookalikes/check",
                headers=chennai_h,
                json={"domain": "hdfcb\u0430nk.com"},
            )
            assert lka.status_code == 200
            assert lka.json()["homoglyph"]["is_confusable"] is True
            assert inspect_homoglyphs("hdfcb\u0430nk.com").skeleton == "hdfcbank.com"
            assert any("homoglyph_idn" in m["signals"] for m in lka.json()["watchlist_matches"])

            # 4. Cross-district ABAC on shared canonical indicator (reported@demo)
            md_csv = _build_csv(
                [
                    [
                        "Complaint ID",
                        "Crime Additional Information",
                        "Suspect Details",
                        "District",
                    ],
                    [
                        f"P12-MD-1-{tag}",
                        "Madurai complaint referencing reported@demo",
                        "reported@demo",
                        "madurai",
                    ],
                ]
            )
            r_md = await client.post(
                "/v1/ingest/batches",
                headers=madurai_h,
                files={"file": ("p12_md.csv", md_csv, "text/csv")},
                data={"confirm_schema": "true"},
            )
            assert r_md.status_code == 200
            batch_ids.append(UUID(r_md.json()["batch_id"]))

            # Madurai sees reported@demo with scoped complaint_count == 1 (never Chennai's 2!)
            md_list = await client.get("/v1/indicators?q=reported@demo", headers=madurai_h)
            assert md_list.status_code == 200
            md_rep = next(x for x in md_list.json() if x["id"] == str(rep_ind_id))
            assert md_rep["complaint_count"] == 1
            assert md_rep["shared_across_districts"] is True

            # Madurai GET /v1/indicators/{rep_ind_id} shows ONLY Madurai complaint_ids
            md_rec = await client.get(f"/v1/indicators/{rep_ind_id}", headers=madurai_h)
            assert md_rec.status_code == 200
            md_cids = md_rec.json()["complaint_ids"]
            assert any(f"P12-MD-1-{tag}" in c for c in md_cids)
            assert not any("P12-CH-" in c for c in md_cids)

            # Madurai complaint search finds its complaint AND returns shared indicator_id
            md_srch = await client.post(
                "/v1/complaints/search",
                headers=madurai_h,
                json={"reference": f"P12-MD-1-{tag}"},
            )
            assert md_srch.status_code == 200
            assert str(rep_ind_id) in [str(x) for x in md_srch.json()["items"][0]["indicator_ids"]]

            # Madurai STILL denied (403) on Chennai-only indicator with no Madurai link
            assert (
                await client.get(f"/v1/indicators/{ch_only_id}", headers=madurai_h)
            ).status_code == 403

            # HQ sees global distinct complaint_count == 3
            hq_list = await client.get("/v1/indicators?q=reported@demo", headers=hq_h)
            assert hq_list.status_code == 200
            hq_rep = next(x for x in hq_list.json() if x["id"] == str(rep_ind_id))
            assert hq_rep["complaint_count"] == 3
    finally:
        app.dependency_overrides.clear()
        async with sm() as sess:
            await sess.execute(
                text(
                    "DELETE FROM config_version "
                    "WHERE config_type = 'mention_correction' AND version_tag = ANY(:tags)"
                ),
                {"tags": [str(c) for c in comp_ids]},
            )
            await sess.execute(
                text("DELETE FROM workflow_operation WHERE batch_id = ANY(:bids)"),
                {"bids": batch_ids},
            )
            await sess.execute(
                text("DELETE FROM complaint WHERE ncrp_id LIKE :pat"), {"pat": f"P12-%-{tag}"}
            )
            await sess.execute(
                text("DELETE FROM ingest_batch WHERE id = ANY(:bids)"), {"bids": batch_ids}
            )
            await sess.execute(
                text("DELETE FROM indicator WHERE id = ANY(:iids)"), {"iids": seeded_ind_ids}
            )
            await sess.execute(
                text(
                    "DELETE FROM workflow_operation WHERE indicator_id IN "
                    "(SELECT id FROM indicator WHERE canonical_value = ANY(:canons))"
                ),
                {"canons": extra_ind_canons},
            )
            await sess.execute(
                text("DELETE FROM indicator WHERE canonical_value = ANY(:canons)"),
                {"canons": extra_ind_canons},
            )
            await sess.commit()
        await eng.dispose()
