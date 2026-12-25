"""Seed SYN-001 and SYN-002 deterministic fixtures for TRACE acceptance tests (P2-B)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession
from trace_api.db.models import (
    Assessment,
    Capture,
    Complaint,
    Edge,
    Indicator,
    IngestBatch,
    Mention,
    Observation,
    Verification,
)
from trace_connectors.mock_blacklist import MockBlacklistConnector
from trace_connectors.mock_domain import MockDomainConnector

from trace_domain import IndicatorType

FROZEN_TS = datetime(2027, 1, 1, 10, 0, 0, tzinfo=UTC)

SYN_001: dict[str, Any] = {
    "external_ref": "SYN-COMP-001",
    "url": "https://syn001.example.in/jobs/apply",
    "domain": "syn001.example.in",
    "indicator_type": "url",
    "registry_status": "previously_reported",
    "blacklist_status": "blacklisted",
    "fraud_category": "job_offer_fraud",
    "payment_mode": "upi",
    "upi_vpa": "pay.scam@ybl",
    "verification_status": "confirmed",
    "risk_score": 82.0,
    "flags_triggered": ["P01", "P04", "P09", "W03", "D01"],
    "captured_at": FROZEN_TS.isoformat(),
}

SYN_002: dict[str, Any] = {
    "external_ref": "SYN-COMP-002",
    "url": "https://syn002-reported.example.in/invest",
    "domain": "syn002-reported.example.in",
    "indicator_type": "url",
    "registry_status": "previously_reported",
    "blacklist_status": "previously_reported",
    "fraud_category": "investment_fraud",
    "payment_mode": "bank_transfer",
    "verification_status": "pending",
    "risk_score": 0.0,
    "flags_triggered": [],
    "captured_at": None,
    "capture_failure": "page_unavailable",
}


async def seed_synthetic_fixtures(
    session: AsyncSession,
    *,
    unit: str = "cyber-chennai",
    district: str = "chennai",
    verifier_id: str = "usr-sup-syn",
) -> dict[str, UUID]:
    """Insert SYN-001 & SYN-002 batch, complaints, indicators, captures, observations."""
    await session.execute(
        delete(Complaint).where(
            Complaint.external_ref.in_([SYN_001["external_ref"], SYN_002["external_ref"]])
        )
    )
    await session.execute(
        delete(Indicator).where(
            Indicator.canonical_value.in_([SYN_001["url"], SYN_002["url"], "+919876543210"])
        )
    )
    await session.execute(delete(IngestBatch).where(IngestBatch.source_name == "syn_fixtures.csv"))
    await session.flush()

    batch_id = uuid4()
    comp_1_id = uuid4()
    comp_2_id = uuid4()
    ind_1_id = uuid4()
    ind_2_id = uuid4()
    shared_reported_id = uuid4()
    ass_1_id = uuid4()
    ass_2_id = uuid4()

    session.add(
        IngestBatch(
            id=batch_id,
            source_name="syn_fixtures.csv",
            unit=unit,
            district=district,
            file_sha256="1" * 64,
            storage_uri="worm://evidence/11/syn_fixtures.csv",
            mapping_profile="ncrp_standard",
            schema_confirmed=True,
            record_count=2,
            accepted_count=2,
            rejected_count=0,
            duplicate_count=0,
            status="completed",
            created_by=verifier_id,
            created_at=FROZEN_TS,
        )
    )
    await session.flush()

    session.add_all(
        [
            Complaint(
                id=comp_1_id,
                batch_id=batch_id,
                external_ref=SYN_001["external_ref"],
                ncrp_id=f"SYN-NCRP-{batch_id.hex[:6]}",
                content_sha256="2" * 64,
                file_sha256="1" * 64,
                source_sheet="Sheet1",
                source_row_number=1,
                language="english",
                unit=unit,
                district=district,
                fraud_category=SYN_001["fraud_category"],
                narrative_redacted="Fake job portal https://syn001.example.in/jobs/apply",
                reported_at=FROZEN_TS,
                created_at=FROZEN_TS,
            ),
            Complaint(
                id=comp_2_id,
                batch_id=batch_id,
                external_ref=SYN_002["external_ref"],
                ncrp_id=f"SYN-NCRP-{batch_id.hex[:6]}",
                content_sha256="3" * 64,
                file_sha256="1" * 64,
                source_sheet="Sheet1",
                source_row_number=2,
                language="english",
                unit=unit,
                district=district,
                fraud_category=SYN_002["fraud_category"],
                narrative_redacted="Investment scam https://syn002-reported.example.in/invest",
                reported_at=FROZEN_TS,
                created_at=FROZEN_TS,
            ),
        ]
    )

    session.add_all(
        [
            Indicator(
                id=ind_1_id,
                indicator_type="url",
                canonical_value=SYN_001["url"],
                registry_status=SYN_001["registry_status"],
                blacklist_status=SYN_001["blacklist_status"],
                complaint_count=1,
                admiralty_grade="B2",
                unit=unit,
                district=district,
                first_seen_at=FROZEN_TS,
                last_seen_at=FROZEN_TS,
            ),
            Indicator(
                id=ind_2_id,
                indicator_type="url",
                canonical_value=SYN_002["url"],
                registry_status=SYN_002["registry_status"],
                blacklist_status=SYN_002["blacklist_status"],
                complaint_count=1,
                admiralty_grade="B2",
                unit=unit,
                district=district,
                first_seen_at=FROZEN_TS,
                last_seen_at=FROZEN_TS,
            ),
            Indicator(
                id=shared_reported_id,
                indicator_type="phone",
                canonical_value="+919876543210",
                registry_status="previously_reported",
                blacklist_status="reported",
                complaint_count=2,
                admiralty_grade="B2",
                unit=unit,
                district=district,
                first_seen_at=FROZEN_TS,
                last_seen_at=FROZEN_TS,
            ),
        ]
    )
    await session.flush()

    session.add_all(
        [
            Mention(
                complaint_id=comp_1_id,
                indicator_id=ind_1_id,
                mention_role="suspect",
                is_victim_pii=False,
                created_at=FROZEN_TS,
            ),
            Mention(
                complaint_id=comp_2_id,
                indicator_id=ind_2_id,
                mention_role="suspect",
                is_victim_pii=False,
                created_at=FROZEN_TS,
            ),
            Edge(
                src_indicator_id=ind_1_id,
                dst_indicator_id=shared_reported_id,
                edge_type="shared_reported_id",
                strength="exact",
                weight=1.0,
                evidence_ref={"reported_id": str(shared_reported_id)},
                created_at=FROZEN_TS,
            ),
            Edge(
                src_indicator_id=shared_reported_id,
                dst_indicator_id=ind_2_id,
                edge_type="shared_reported_id",
                strength="exact",
                weight=1.0,
                evidence_ref={"reported_id": str(shared_reported_id)},
                created_at=FROZEN_TS,
            ),
        ]
    )

    dom_conn = MockDomainConnector()
    bl_conn = MockBlacklistConnector()
    dom1 = await dom_conn.lookup(IndicatorType.DOMAIN, SYN_001["domain"])
    bl1 = await bl_conn.lookup(IndicatorType.DOMAIN, SYN_001["domain"])
    dom2 = await dom_conn.lookup(IndicatorType.DOMAIN, SYN_002["domain"])
    bl2 = await bl_conn.lookup(IndicatorType.DOMAIN, SYN_002["domain"])

    session.add_all(
        [
            Observation(
                observed_at=FROZEN_TS,
                indicator_id=ind_1_id,
                source=dom1.source_name,
                observation_type="domain_intel",
                payload=dom1.details,
            ),
            Observation(
                observed_at=FROZEN_TS,
                indicator_id=ind_1_id,
                source=bl1.source_name,
                observation_type="blacklist",
                payload=bl1.details,
            ),
            Observation(
                observed_at=FROZEN_TS,
                indicator_id=ind_2_id,
                source=dom2.source_name,
                observation_type="domain_intel",
                payload=dom2.details,
            ),
            Observation(
                observed_at=FROZEN_TS,
                indicator_id=ind_2_id,
                source=bl2.source_name,
                observation_type="blacklist",
                payload=bl2.details,
            ),
        ]
    )

    session.add_all(
        [
            Capture(
                indicator_id=ind_1_id,
                job_id=uuid4(),
                target_url=SYN_001["url"],
                http_status=200,
                failure_code=None,
                final_url=SYN_001["url"],
                captured_at=FROZEN_TS,
            ),
            Capture(
                indicator_id=ind_2_id,
                job_id=uuid4(),
                target_url=SYN_002["url"],
                http_status=None,
                failure_code=SYN_002["capture_failure"],
                final_url=None,
                captured_at=FROZEN_TS,
            ),
        ]
    )

    session.add_all(
        [
            Assessment(
                id=ass_1_id,
                indicator_id=ind_1_id,
                fraud_category=SYN_001["fraud_category"],
                risk_score=SYN_001["risk_score"],
                verification_status=SYN_001["verification_status"],
                verified_by=verifier_id,
                whitelisted_conflict=False,
                unit=unit,
                district=district,
                ruleset_version="tn-ccw-default-v1",
                rationale={
                    "final_level": "critical",
                    "recommended_action": "section_79_3_b_notice",
                    "classification": {
                        "primary_category": SYN_001["fraud_category"],
                        "website_type": "job_portal",
                        "fraud_type": SYN_001["fraud_category"],
                        "confidence": 0.93,
                    },
                    "input_snapshot": {
                        "domain": dom1.details,
                        "payment": {
                            "modes": [SYN_001["payment_mode"]],
                            "vpas": [SYN_001["upi_vpa"]],
                            "gateways": [],
                            "crypto_addresses": [],
                            "anonymous_transfer": False,
                        },
                    },
                    "payment": {"percentage": 75.0},
                    "overall": {
                        "percentage": SYN_001["risk_score"],
                        "flags": [
                            {
                                "id": fid,
                                "group": "payment" if fid.startswith("P") else "domain",
                                "applicable": True,
                                "triggered": True,
                                "weight": 15,
                            }
                            for fid in SYN_001["flags_triggered"]
                        ],
                    },
                },
                created_at=FROZEN_TS,
            ),
            Assessment(
                id=ass_2_id,
                indicator_id=ind_2_id,
                fraud_category=SYN_002["fraud_category"],
                risk_score=SYN_002["risk_score"],
                verification_status=SYN_002["verification_status"],
                whitelisted_conflict=False,
                unit=unit,
                district=district,
                ruleset_version="tn-ccw-default-v1",
                rationale={
                    "final_level": "unknown",
                    "status": "insufficient_evidence",
                    "recommended_action": "verify",
                    "capture_failure": SYN_002["capture_failure"],
                    "input_snapshot": {
                        "domain": dom2.details,
                        "payment": {"modes": [SYN_002["payment_mode"]], "gateways": []},
                    },
                    "payment": {"insufficient_evidence": True, "applicable_count": 0},
                    "overall": {"insufficient_evidence": True, "applicable_count": 0},
                    "classification": {
                        "primary_category": SYN_002["fraud_category"],
                        "website_type": "investment_portal",
                        "fraud_type": SYN_002["fraud_category"],
                        "confidence": 0.4,
                    },
                },
                created_at=FROZEN_TS,
            ),
        ]
    )
    await session.flush()

    session.add(
        Verification(
            assessment_id=ass_1_id,
            verifier_id=verifier_id,
            decision="confirmed",
            notes="SYN-001 verified",
            verified_at=FROZEN_TS,
        )
    )
    await session.flush()

    return {
        "batch_id": batch_id,
        "syn001_indicator_id": ind_1_id,
        "syn002_indicator_id": ind_2_id,
        "syn001_assessment_id": ass_1_id,
        "syn002_assessment_id": ass_2_id,
        "shared_reported_id": shared_reported_id,
    }
