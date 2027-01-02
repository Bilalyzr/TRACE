"""Temporal Core Zone activities integrating Enclave NATS, Payment/Kit Intel, Graph & Scoring."""

from __future__ import annotations

import base64
import hashlib
import os
import re
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import urlsplit

from temporalio import activity

from trace_agents import (
    ChangeTriageAgent,
    ChangeTriageInput,
    ClassificationAgent,
    ClassificationInput,
    LLMClientProtocol,
)
from trace_connectors import discover_connectors
from trace_domain import IndicatorType
from trace_extract import canonicalize_indicator
from trace_graph import (
    IndicatorSignalBundle,
    compute_incremental_clusters,
    extract_infrastructure_edges,
)
from trace_scoring import RiskScoringEngine
from trace_worker_core.content import KnownFraudKitRecord, analyze_content_and_kit
from trace_worker_core.monitoring import (
    MonitorSnapshot,
    compute_monitor_diff,
    compute_next_run,
    tier_schedule_for_level,
)
from trace_worker_core.payment import analyze_payment
from trace_worker_core.workflows.models import (
    CaptureOutcome,
    ClassificationSummary,
    ContentKitOutcome,
    EnrichmentOutcome,
    GraphUpdateOutcome,
    HumanVerificationSignal,
    IndicatorWorkflowInput,
    PaymentOutcome,
    RegistryResolution,
    ScoreSummary,
    ThreatIntelOutcome,
)


class EnclaveBridgeProtocol(Protocol):
    async def collect(self, indicator_id: str, url: str, egress_profile: str) -> CaptureOutcome: ...
    async def enrich(self, indicator_id: str, domain: str) -> EnrichmentOutcome: ...


_FRAUD_CATEGORY_TO_WEBSITE_TYPE: dict[str, str] = {
    "investment_trading_scam": "investment_portal",
    "job_recruitment_scam": "job_portal",
    "instant_loan_app_scam": "loan_website",
    "customer_care_impersonation": "fake_customer_care_website",
    "digital_arrest_extortion": "scam_fraud_landing_page",
    "govt_scheme_impersonation": "fake_govt_portal",
    "kyc_banking_phishing": "phishing_website",
    "upi_qr_payment_scam": "fraudulent_payment_website",
    "ecommerce_marketplace_fraud": "fake_ecommerce_website",
    "crypto_ponzi_fraud": "cryptocurrency_scam_website",
    "apk_malware_dropper": "malware_malicious_download_website",
    "parcel_customs_scam": "fake_courier_customs_portal",
    "sextortion_blackmail": "extortion_scam_landing_page",
    "romance_matrimonial_scam": "fake_matrimonial_dating_site",
    "otp_card_vishing": "card_otp_phishing_site",
    "utility_bill_scam": "fake_utility_billing_portal",
    "lottery_prize_scam": "fake_lottery_prize_portal",
    "remote_access_tech_support": "tech_support_scam_website",
    "illegal_betting_gaming": "illegal_betting_gaming_site",
    "mule_payment_infrastructure": "mule_payment_gateway_site",
    "other_cyber_fraud": "suspicious_website",
}


class InMemoryGraphState:
    """Thread/async-safe stateful store used by activities & Temporal E2E test runner."""

    def __init__(self) -> None:
        self.registry: dict[str, RegistryResolution] = {}
        self.bundles: dict[str, IndicatorSignalBundle] = {}
        self.cluster_map: dict[str, str] = {}
        self.captures: dict[str, CaptureOutcome] = {}
        self.enrichments: dict[str, EnrichmentOutcome] = {}
        self.payments: dict[str, PaymentOutcome] = {}
        self.contents: dict[str, ContentKitOutcome] = {}
        self.monitor_jobs: dict[str, dict[str, Any]] = {}
        self.snapshots: dict[str, list[MonitorSnapshot]] = {}
        self.alerts: list[dict[str, Any]] = []
        self.review_queue: dict[str, dict[str, Any]] = {}


class CoreWorkflowActivities:
    """Typed Temporal activities for BatchIngest, IndicatorWorkflow, and MonitorPlanner."""

    def __init__(
        self,
        *,
        enclave_bridge: EnclaveBridgeProtocol | None = None,
        classification_llm: LLMClientProtocol | None = None,
        triage_llm: LLMClientProtocol | None = None,
        state: InMemoryGraphState | None = None,
        scoring_engine: RiskScoringEngine | None = None,
    ) -> None:
        self.enclave_bridge = enclave_bridge
        self.classification_llm = classification_llm
        self.triage_llm = triage_llm
        self.state = state or InMemoryGraphState()
        self.scoring_engine = scoring_engine or RiskScoringEngine()

    @activity.defn
    async def resolve_registry(self, inp: IndicatorWorkflowInput) -> RegistryResolution:
        existing = self.state.registry.get(inp.indicator_id)
        if existing is not None:
            return existing
        itype = (
            IndicatorType(inp.indicator_type)
            if inp.indicator_type in {t.value for t in IndicatorType}
            else IndicatorType.URL
        )
        canonical = canonicalize_indicator(itype, inp.url_or_value) or inp.url_or_value.strip()
        res = RegistryResolution(
            indicator_id=inp.indicator_id,
            canonical_value=canonical,
            registry_status="new",
            is_whitelisted=False,
        )
        self.state.registry[inp.indicator_id] = res
        return res

    @activity.defn
    async def collect_capture(self, inp: IndicatorWorkflowInput) -> CaptureOutcome:
        if self.enclave_bridge is not None:
            cap = await self.enclave_bridge.collect(
                inp.indicator_id, inp.url_or_value, inp.egress_profile
            )
        else:
            cap = CaptureOutcome(
                success=True,
                final_url=inp.url_or_value,
                http_status=200,
                evidence_ids=[f"evd-cap-{inp.indicator_id}"],
            )
        self.state.captures[inp.indicator_id] = cap
        return cap

    @activity.defn
    async def enrich_domain(self, inp: IndicatorWorkflowInput) -> EnrichmentOutcome:
        host = urlsplit(inp.url_or_value).hostname or inp.url_or_value
        if self.enclave_bridge is not None:
            enr = await self.enclave_bridge.enrich(inp.indicator_id, host)
        else:
            from trace_connectors.mock_domain import MockDomainConnector

            dom_obs = await MockDomainConnector().lookup(IndicatorType.DOMAIN, host)
            det = dom_obs.details if dom_obs.matched else {}
            enr = EnrichmentOutcome(
                domain=host,
                ips=list(det.get("ips", [])),
                nameservers=list(det.get("nameservers", [])),
                hosting_provider=str(det.get("hosting_provider", "")),
                registrar=str(det.get("registrar", "")),
                created_at=det.get("created_at"),
            )
        self.state.enrichments[inp.indicator_id] = enr
        return enr

    @activity.defn
    async def check_threat_intel(self, inp: IndicatorWorkflowInput) -> ThreatIntelOutcome:
        host = urlsplit(inp.url_or_value).hostname or inp.url_or_value
        connectors = discover_connectors()
        matched_sources: list[str] = []
        blacklist_state: str | None = None
        for name, conn in sorted(connectors.items()):
            if not conn.is_enabled() or name == "mock_domain_intel":
                continue
            obs = await conn.lookup(IndicatorType.DOMAIN, host)
            if "blacklist_state" in obs.details:
                blacklist_state = str(obs.details["blacklist_state"])
            if obs.matched:
                matched_sources.append(str(obs.details.get("source") or name))
        return ThreatIntelOutcome(
            checked=True,
            matched=bool(matched_sources),
            sources=matched_sources,
            blacklist_status=blacklist_state or ("reported" if matched_sources else "not_found"),
        )

    @activity.defn
    async def navigate_agent(
        self, inp: IndicatorWorkflowInput, cap: CaptureOutcome
    ) -> CaptureOutcome:
        """Bounded same-site navigation toward payment/registration/contact pages (NAV-1..5)."""
        import re as _re
        from urllib.parse import urljoin

        base_url = cap.final_url or inp.url_or_value
        base_host = (urlsplit(base_url).hostname or "").lower()
        hrefs = _re.findall(r'href=["\']([^"\'#]+)["\']', cap.dom_html or "", flags=_re.I)
        priority_words = ("pay", "deposit", "checkout", "register", "apply", "contact", "login")
        targets: list[str] = []
        for raw in hrefs:
            abs_url = urljoin(base_url, raw)
            parsed = urlsplit(abs_url)
            if (
                parsed.scheme not in ("http", "https")
                or (parsed.hostname or "").lower() != base_host
            ):
                continue
            if any(w in parsed.path.lower() for w in priority_words) and abs_url not in targets:
                targets.append(abs_url)
        if not targets:
            return cap
        merged_refs = list(dict.fromkeys([*cap.page_references, *targets[:3]]))
        if self.enclave_bridge is None:
            cap.page_references = merged_refs
            return cap
        sub = await self.enclave_bridge.collect(inp.indicator_id, targets[0], inp.egress_profile)
        if not sub.success:
            cap.page_references = merged_refs
            return cap
        sub.images_b64 = [*cap.images_b64, *sub.images_b64]
        sub.evidence_ids = list(dict.fromkeys([*cap.evidence_ids, *sub.evidence_ids]))
        sub.redirect_targets = list(dict.fromkeys([*cap.redirect_targets, *sub.redirect_targets]))
        sub.page_references = merged_refs
        self.state.captures[inp.indicator_id] = sub
        return sub

    async def run_payment_analysis(
        self,
        inp: IndicatorWorkflowInput,
        cap: CaptureOutcome,
        *,
        claimed_entity: str | None = None,
        claimed_category: str | None = None,
        historical_payment_observations: list[list[str]] | None = None,
        confirmed_unauthorised_gateway: bool = False,
        confirmed_unauthorised_gateway_source: str | None = None,
    ) -> PaymentOutcome:
        images = [base64.b64decode(b) for b in cap.images_b64 if b]
        js_texts = [
            base64.b64decode(b).decode("utf-8", errors="ignore") for b in cap.js_blobs_b64 if b
        ]
        hist_sets: list[set[str]] = []
        if historical_payment_observations is not None:
            hist_sets = [set(s) for s in historical_payment_observations if s]
        else:
            for prev_snap in self.state.snapshots.get(inp.indicator_id, []):
                if prev_snap.payment_ids:
                    hist_sets.append(set(prev_snap.payment_ids))
        res = analyze_payment(
            site_url=cap.final_url or inp.url_or_value,
            dom_html=cap.dom_html,
            visible_text=cap.visible_text,
            images=images,
            har_entries=cap.har_entries,
            js_texts=js_texts,
            claimed_entity=claimed_entity
            or (
                str(cap.page_flags["_claimed_entity"])
                if cap.page_flags.get("_claimed_entity")
                else None
            ),
            claimed_category=claimed_category
            or (
                str(cap.page_flags["_claimed_category"])
                if cap.page_flags.get("_claimed_category")
                else None
            ),
            historical_payment_observations=hist_sets or None,
            confirmed_unauthorised_gateway=confirmed_unauthorised_gateway,
            confirmed_unauthorised_gateway_source=confirmed_unauthorised_gateway_source,
        )
        ctx = dict(res.scoring_context)
        ctx["qr_payloads"] = list(res.qr_payloads)
        if res.ocr_extraction.raw_text.strip():
            ctx["ocr_text_excerpt"] = res.ocr_extraction.raw_text.strip()[:500]
        out = PaymentOutcome(
            modes=list(res.modes),
            vpas=[v.vpa for v in res.vpas],
            bank_accounts=list(res.bank_accounts),
            crypto_addresses=list(res.crypto_addresses),
            merchant_ids=list(res.gateway_fingerprint.merchant_ids),
            red_flags=list(res.red_flags_triggered),
            scoring_context=ctx,
            promoted_indicators=[
                {"indicator_type": p.indicator_type.value, "canonical_value": p.canonical_value}
                for p in res.promotions
            ],
        )
        self.state.payments[inp.indicator_id] = out
        return out

    @activity.defn
    async def analyze_payment_activity(
        self,
        inp: IndicatorWorkflowInput,
        cap: CaptureOutcome,
    ) -> PaymentOutcome:
        return await self.run_payment_analysis(inp, cap)

    @activity.defn
    async def analyze_content_kit_activity(
        self, inp: IndicatorWorkflowInput, cap: CaptureOutcome
    ) -> ContentKitOutcome:
        if not cap.success and not cap.dom_html.strip() and not cap.visible_text.strip():
            out = ContentKitOutcome(scoring_context={"analyzed": False})
            self.state.contents[inp.indicator_id] = out
            return out
        fav = base64.b64decode(cap.favicon_b64) if cap.favicon_b64 else None
        shot = base64.b64decode(cap.images_b64[0]) if cap.images_b64 else None
        js_blobs = [base64.b64decode(b) for b in cap.js_blobs_b64 if b]

        known_records: list[KnownFraudKitRecord] = []
        for iid, bundle in self.state.bundles.items():
            if iid == inp.indicator_id:
                continue
            from trace_worker_core.content import KitFingerprint

            known_records.append(
                KnownFraudKitRecord(
                    indicator_id=iid,
                    domain=bundle.canonical_value,
                    fingerprint=KitFingerprint(
                        favicon_mmh3=bundle.favicon_mmh3,
                        dom_simhash=bundle.dom_simhash or "0" * 16,
                        screenshot_phash=bundle.screenshot_phash,
                        screenshot_dhash=None,
                        js_bundle_sha256=(),
                        text_embedding=bundle.text_embedding,
                    ),
                    evidence_ids=tuple(bundle.evidence_ids),
                )
            )

        res = await analyze_content_kit_with_known(
            site_url=cap.final_url or inp.url_or_value,
            dom_html=cap.dom_html,
            visible_text=cap.visible_text,
            title=cap.title,
            page_flags=cap.page_flags,
            favicon_bytes=fav,
            screenshot_bytes=shot,
            js_blobs=js_blobs,
            known_fraud_sites=known_records,
        )
        out = ContentKitOutcome(
            claimed_entity=res.claims.claimed_entity,
            favicon_mmh3=res.fingerprint.favicon_mmh3,
            dom_simhash=res.fingerprint.dom_simhash,
            screenshot_phash=res.fingerprint.screenshot_phash,
            text_embedding=res.fingerprint.text_embedding,
            red_flags=list(res.red_flags_triggered),
            scoring_context=res.scoring_context,
            similar_sites=[
                {
                    "indicator_id": s.indicator_id,
                    "domain": s.domain,
                    "similarity_score": s.similarity_score,
                }
                for s in res.similar_sites
            ],
        )
        self.state.contents[inp.indicator_id] = out
        return out

    @activity.defn
    async def update_graph_and_cluster(
        self,
        inp: IndicatorWorkflowInput,
        cap: CaptureOutcome,
        enr: EnrichmentOutcome,
        pay: PaymentOutcome,
        cnt: ContentKitOutcome,
    ) -> GraphUpdateOutcome:
        bundle = IndicatorSignalBundle(
            indicator_id=inp.indicator_id,
            canonical_value=inp.url_or_value,
            indicator_type=inp.indicator_type,
            ips=enr.ips,
            cdn_providers=enr.cdn_providers,
            nameservers=enr.nameservers,
            cert_fingerprints_or_sans=enr.cert_sans,
            registrant_pattern=enr.registrant_pattern,
            gateway_merchant_ids=pay.merchant_ids,
            vpas=pay.vpas,
            redirect_targets=cap.redirect_targets,
            page_references=cap.page_references,
            favicon_mmh3=cnt.favicon_mmh3,
            dom_simhash=cnt.dom_simhash,
            screenshot_phash=cnt.screenshot_phash,
            text_embedding=cnt.text_embedding,
            evidence_ids=list(cap.evidence_ids),
        )
        self.state.bundles[inp.indicator_id] = bundle

        bundles_list = list(self.state.bundles.values())
        edge_report = extract_infrastructure_edges(bundles_list)
        clust = compute_incremental_clusters(
            bundles_list,
            list(edge_report.edges),
            existing_cluster_map=self.state.cluster_map,
        )
        self.state.cluster_map.update(clust.indicator_cluster_map)

        cid = clust.indicator_cluster_map.get(inp.indicator_id)
        summary = next((c for c in clust.clusters if c.cluster_id == cid), None)
        return GraphUpdateOutcome(
            edges_created=len(edge_report.edges),
            suppressed_cdn_edges=edge_report.suppressed_cdn_ip_edges,
            cluster_id=cid,
            cluster_size=summary.size if summary else 1,
            cluster_members=list(summary.member_ids) if summary else [inp.indicator_id],
        )

    async def run_classification(
        self,
        inp: IndicatorWorkflowInput,
        cap: CaptureOutcome,
        pay: PaymentOutcome,
        cnt: ContentKitOutcome,
        ti: ThreatIntelOutcome,
        *,
        enr: EnrichmentOutcome | None = None,
        reg: RegistryResolution | None = None,
        complaint_narrative_summary: str = "",
        graph_context: dict[str, Any] | None = None,
        mode_override: str | None = None,
    ) -> ClassificationSummary:
        """Run classification with full grounded context and explicit mode provenance (CLS-1..5)."""
        ev_ids = [eid for eid in cap.evidence_ids if eid and not eid.startswith("evd-fake")]
        has_capture_evidence = bool(cap.success and ev_ids)

        if not has_capture_evidence and self.classification_llm is None:
            return ClassificationSummary(
                primary_category="suspicious_undetermined",
                secondary_categories=[],
                confidence=0.0,
                rationale=(
                    "Classification unavailable: no verified capture evidence available "
                    "and no local LLM configured; routed to human review."
                ),
                evidence_ids=[],
                recommendation_only=True,
                website_type="unknown",
                fraud_type="suspicious_undetermined",
                mode="unavailable",
                model_version=None,
            )

        if self.classification_llm is None:
            # C03 covers multiple offer types. Use the matched claim for attribution.
            claims = cnt.scoring_context.get("matched_claims") or []
            if any(re.search(r"\bguaranteed\s+job\b", str(c), re.I) for c in claims):
                _primary = "job_recruitment_scam"
            elif any(re.search(r"\bguaranteed\s+loan\b", str(c), re.I) for c in claims):
                _primary = "instant_loan_app_scam"
            elif "C03" in cnt.red_flags:
                _primary = "investment_trading_scam"
            elif cnt.scoring_context.get("fake_govt_or_institutional_identity"):
                _primary = "govt_scheme_impersonation"
            elif cnt.scoring_context.get("credential_harvesting"):
                _primary = "kyc_banking_phishing"
            elif cnt.red_flags or pay.red_flags or ti.matched:
                _primary = "other_cyber_fraud"
            else:
                trusted = bool(reg and reg.is_whitelisted)
                return ClassificationSummary(
                    primary_category="benign_legitimate" if trusted else "suspicious_undetermined",
                    secondary_categories=[],
                    confidence=0.0,
                    rationale=(
                        "Registry whitelist and no conflicting signals. Pending human review."
                        if trusted
                        else "Insufficient category evidence. Pending human review."
                    ),
                    evidence_ids=list(ev_ids),
                    recommendation_only=True,
                    website_type="unknown",
                    fraud_type="benign_legitimate" if trusted else "suspicious_undetermined",
                    mode="deterministic_fallback",
                    model_version="deterministic-fallback-v1",
                )
            return ClassificationSummary(
                primary_category=_primary,
                secondary_categories=[],
                confidence=0.75,
                rationale=(
                    "Deterministic rule fallback (local LLM unavailable) — "
                    "not produced by LLM reasoning; pending human verification."
                ),
                evidence_ids=list(ev_ids),
                recommendation_only=True,
                website_type=_FRAUD_CATEGORY_TO_WEBSITE_TYPE.get(_primary, "suspicious_website"),
                fraud_type=_primary,
                mode="deterministic_fallback",
                model_version="deterministic-fallback-v1",
            )

        if not ev_ids:
            return ClassificationSummary(
                primary_category="suspicious_undetermined",
                secondary_categories=[],
                confidence=0.0,
                rationale=(
                    "Classification unavailable: zero verified evidence IDs available for "
                    "grounded LLM citation; routed to human review."
                ),
                evidence_ids=[],
                recommendation_only=True,
                website_type="unknown",
                fraud_type="suspicious_undetermined",
                mode="unavailable",
                model_version=None,
            )

        domain_infra: dict[str, Any] = {}
        if enr is not None:
            domain_infra = {
                "domain": enr.domain,
                "created_at": enr.created_at,
                "registrar": enr.registrar,
                "hosting_provider": enr.hosting_provider,
                "hosting_asn": enr.hosting_asn,
                "ips": list(enr.ips),
                "historical_ips": list(enr.historical_ips),
                "nameservers": list(enr.nameservers),
                "cdn_providers": list(enr.cdn_providers),
                "tls_issuer": enr.tls_issuer,
                "is_lookalike": enr.is_lookalike,
                "matched_brand": enr.matched_brand,
            }
        indicator_history: dict[str, Any] = {}
        if reg is not None:
            indicator_history["registry_status"] = reg.registry_status
            indicator_history["is_whitelisted"] = reg.is_whitelisted
            indicator_history["prior_observations"] = reg.prior_observations
        if graph_context:
            indicator_history["graph"] = dict(graph_context)

        agent = ClassificationAgent(llm_client=self.classification_llm)
        c_in = ClassificationInput(
            indicator_id=inp.indicator_id,
            url=cap.final_url or inp.url_or_value,
            complaint_narrative_summary=complaint_narrative_summary,
            url_lookalike_features={
                "source_url": inp.url_or_value,
                "final_url": cap.final_url,
                "is_lookalike": enr.is_lookalike if enr else False,
                "matched_brand": enr.matched_brand if enr else None,
            },
            content_claims=cnt.scoring_context,
            page_forms=cap.page_flags,
            payment_summary={
                "modes": pay.modes,
                "vpas": pay.vpas,
                "bank_accounts": pay.bank_accounts,
                "crypto_addresses": pay.crypto_addresses,
                "merchant_ids": pay.merchant_ids,
                "red_flags": pay.red_flags,
            },
            domain_infra=domain_infra,
            blacklist_hits=[
                {
                    "matched": ti.matched,
                    "status": ti.blacklist_status,
                    "sources": ti.sources,
                }
            ],
            similar_verified_sites=cnt.similar_sites,
            indicator_history=indicator_history,
            available_evidence_ids=list(ev_ids),
        )
        res = await agent.classify(c_in)
        if res.output is None:
            err_msg = "; ".join(res.validation_errors) if res.validation_errors else "no_output"
            return ClassificationSummary(
                primary_category="suspicious_undetermined",
                confidence=0.0,
                rationale=f"Classification routed to human review ({err_msg}).",
                evidence_ids=list(ev_ids),
                recommendation_only=True,
                website_type="unknown",
                fraud_type="suspicious_undetermined",
                mode="fallback_validation_failed",
                model_version=res.agent_result.trace.model_version or None,
            )
        return ClassificationSummary(
            primary_category=res.output.primary_category,
            secondary_categories=list(res.output.secondary_categories),
            confidence=res.output.confidence,
            rationale=res.output.rationale,
            evidence_ids=list(res.output.evidence_ids),
            recommendation_only=True,
            website_type=getattr(res.output, "website_type", None)
            or _FRAUD_CATEGORY_TO_WEBSITE_TYPE.get(
                res.output.primary_category, "suspicious_website"
            ),
            fraud_type=getattr(res.output, "fraud_type", None) or res.output.primary_category,
            mode=mode_override or "llm",
            model_version=res.agent_result.trace.model_version or None,
        )

    @activity.defn
    async def classify_agent_activity(
        self,
        inp: IndicatorWorkflowInput,
        cap: CaptureOutcome,
        pay: PaymentOutcome,
        cnt: ContentKitOutcome,
        ti: ThreatIntelOutcome,
    ) -> ClassificationSummary:
        return await self.run_classification(inp, cap, pay, cnt, ti)

    async def run_scoring(
        self,
        reg: RegistryResolution,
        enr: EnrichmentOutcome,
        ti: ThreatIntelOutcome,
        pay: PaymentOutcome,
        cnt: ContentKitOutcome,
        *,
        capture_failed: bool = False,
        graph_context: dict[str, Any] | None = None,
    ) -> ScoreSummary:
        """Compute reproducible website & overall score using grounded evidence (no proxies)."""
        domain_age_days: int | None = None
        if enr.created_at:
            try:
                created_dt = datetime.fromisoformat(enr.created_at.replace("Z", "+00:00"))
                if created_dt.tzinfo is None:
                    created_dt = created_dt.replace(tzinfo=UTC)
                frozen_raw = os.environ.get("TRACE_FROZEN_CLOCK_UTC", "").strip()
                ref_dt = datetime.now(UTC)
                if frozen_raw:
                    try:
                        parsed_ref = datetime.fromisoformat(frozen_raw.replace("Z", "+00:00"))
                        ref_dt = (
                            parsed_ref
                            if parsed_ref.tzinfo is not None
                            else parsed_ref.replace(tzinfo=UTC)
                        )
                    except ValueError:
                        pass
                domain_age_days = max(0, (ref_dt - created_dt).days)
            except ValueError:
                domain_age_days = None

        gctx = dict(graph_context or {})
        linked_bl_domains = int(gctx.get("linked_blacklisted_domains", 0) or 0)
        linked_mal_infra = bool(gctx.get("linked_malicious_infra", False))
        cohosted_susp_cnt = int(gctx.get("cohosted_suspicious_count", 0) or 0)
        prior_ncrp = int(gctx.get("prior_ncrp_complaints", 0) or 0)
        prior_internal = int(gctx.get("prior_internal_reports", 0) or 0)
        if not prior_internal and reg.registry_status in ("previously_reported", "blacklisted"):
            prior_internal = 1
        prior_takedown = bool(
            gctx.get("prior_takedown", reg.registry_status == "previously_actioned")
        )

        # Grounded payment-ID reuse check across distinct indicators (never prior_observations).
        # Never read payment IDs from a failed capture.
        reused_pay_count = int(gctx.get("reused_payment_id_count", 0) or 0)
        if not capture_failed and "reused_payment_id_count" not in gctx:
            current_pay_ids = set(pay.vpas + pay.merchant_ids)
            if current_pay_ids and self.state.bundles:
                reused_pay_count = sum(
                    1
                    for iid, b in self.state.bundles.items()
                    if iid != reg.indicator_id
                    and (set(b.vpas) | set(b.gateway_merchant_ids)) & current_pay_ids
                )

        # Failed captures must never contribute fabricated content/payment inputs.
        pay_ctx = {} if capture_failed else pay.scoring_context
        cnt_ctx = {"analyzed": False} if capture_failed else cnt.scoring_context
        has_real_domain_intel = bool(enr.dns_checked or enr.rdap_checked or enr.tls_checked)
        has_signal_evidence = bool(
            (not capture_failed and (cnt_ctx.get("analyzed") or pay_ctx.get("info_found")))
            or has_real_domain_intel
            or bool(enr.ips)
            or ti.matched
            or linked_bl_domains > 0
            or reused_pay_count > 0
        )
        distinct_ips = sorted(set(enr.ips) | set(enr.historical_ips))
        dns_hist_cnt = len(set(enr.historical_ips))
        snapshot = {
            "indicator": {"is_whitelisted": reg.is_whitelisted},
            "payment": pay_ctx,
            "domain": {
                "created_at": enr.created_at,
                "expiration_date": enr.expiration_date,
                "domain_status": list(enr.domain_status),
                "domain_age_days": domain_age_days,
                "registrar": enr.registrar,
                "registrar_abuse_email": enr.registrar_abuse_email,
                "hosting_provider": enr.hosting_provider,
                "hosting_asn": enr.hosting_asn,
                "cdn_provider": enr.cdn_providers[0] if enr.cdn_providers else None,
                "nameservers": list(enr.nameservers),
                "mx_records": list(enr.mx_records),
                "ips": list(enr.ips),
                "historical_ips": list(enr.historical_ips),
                "tls_issuer": enr.tls_issuer or None,
                "tls_valid_until": enr.tls_valid_until,
                "tls_fingerprint": enr.tls_fingerprint or None,
                "rdap_checked": enr.rdap_checked,
                "whois_privacy_or_unavailable": enr.whois_privacy_or_unavailable,
                "dns_checked": enr.dns_checked,
                "ip_known": bool(enr.ips),
                "infra_graph_checked": bool(gctx.get("infra_graph_checked", False)),
                "cohosted_suspicious_count": cohosted_susp_cnt,
                "lookalike_checked": enr.lookalike_checked,
                "is_lookalike": enr.is_lookalike,
                "matched_brand": enr.matched_brand,
                "brand_category": enr.brand_category,
                "ti_checked": ti.checked and has_signal_evidence,
                "ti_matched": ti.matched,
                "tls_checked": enr.tls_checked,
                "tls_suspicious": enr.tls_suspicious,
                "frequent_dns_changes": dns_hist_cnt >= 2 and len(distinct_ips) >= 3,
                "dns_history_count": dns_hist_cnt,
            },
            "content": cnt_ctx,
            "intelligence": {
                "checked": has_signal_evidence,
                "prior_ncrp_complaints": prior_ncrp,
                "prior_internal_reports": prior_internal,
                "prior_takedown": prior_takedown,
                "linked_blacklisted_domains": linked_bl_domains,
                "linked_malicious_infra": linked_mal_infra,
                "similar_fraud_sites": 0 if capture_failed else len(cnt.similar_sites),
                "reused_payment_ids": reused_pay_count,
            },
        }
        res = self.scoring_engine.score(snapshot)
        return ScoreSummary(
            ruleset_version=res.ruleset_version,
            payment_percentage=res.payment.percentage,
            overall_percentage=res.overall.percentage,
            final_level=res.final_level.value,
            status=res.status,
            recommended_action=res.recommended_action.value,
            notice_blocked=res.notice_blocked,
            triggered_flags=[f.id for f in res.overall.flags if f.triggered],
            input_snapshot=res.input_snapshot,
            raw_percentage=res.overall.raw_percentage,
            payment_raw_percentage=res.payment.raw_percentage,
            overrides_applied=list(res.overrides_applied),
            snapshot_sha256=res.snapshot_sha256,
        )

    @activity.defn
    async def score_rules_activity(
        self,
        reg: RegistryResolution,
        enr: EnrichmentOutcome,
        ti: ThreatIntelOutcome,
        pay: PaymentOutcome,
        cnt: ContentKitOutcome,
    ) -> ScoreSummary:
        return await self.run_scoring(reg, enr, ti, pay, cnt)

    @activity.defn
    async def enqueue_review_activity(
        self,
        inp: IndicatorWorkflowInput,
        cls_out: ClassificationSummary,
        score_out: ScoreSummary,
    ) -> str:
        self.state.review_queue[inp.indicator_id] = {
            "indicator_id": inp.indicator_id,
            "provenance": inp.provenance,
            "classification": asdict(cls_out),
            "score": asdict(score_out),
            "status": "pending",
        }
        return inp.indicator_id

    @activity.defn
    async def recompute_verified_score_activity(
        self,
        inp: IndicatorWorkflowInput,
        score_out: ScoreSummary,
        signal: HumanVerificationSignal,
    ) -> ScoreSummary:
        res = self.scoring_engine.score(score_out.input_snapshot)
        final_lvl = res.final_level.value
        if signal.decision == "benign_false_positive":
            rec_action = "none"
        elif signal.decision == "confirmed" and final_lvl in ("high", "critical"):
            rec_action = "none" if res.notice_blocked else "notice"
        elif signal.decision == "confirmed":
            rec_action = "monitor"
        else:
            rec_action = "verify"
        return ScoreSummary(
            ruleset_version=res.ruleset_version,
            payment_percentage=res.payment.percentage,
            overall_percentage=res.overall.percentage,
            final_level=final_lvl,
            status=f"verified:{signal.decision}",
            recommended_action=rec_action,
            notice_blocked=res.notice_blocked,
            triggered_flags=score_out.triggered_flags,
            input_snapshot=res.input_snapshot,
        )

    @activity.defn
    async def enroll_monitoring_activity(
        self,
        inp: IndicatorWorkflowInput,
        final_level: str,
        cap: CaptureOutcome,
        enr: EnrichmentOutcome,
        pay: PaymentOutcome,
        cnt: ContentKitOutcome,
    ) -> str:
        actioned = final_level in ("high", "critical")
        tier, cron, interval_s = tier_schedule_for_level(final_level, actioned=False)
        now = datetime.now(UTC)
        snap = MonitorSnapshot(
            indicator_id=inp.indicator_id,
            domain=enr.domain,
            captured_at=now,
            ips=list(enr.ips),
            dns_records={"A": list(enr.ips), "NS": list(enr.nameservers)},
            hosting_provider=enr.hosting_provider,
            registrar=enr.registrar,
            tls_fingerprint=enr.tls_fingerprint,
            content_sha256=hashlib.sha256(cap.dom_html.encode("utf-8")).hexdigest()
            if cap.dom_html
            else "",
            payment_ids=sorted(set(pay.vpas + pay.bank_accounts + pay.crypto_addresses)),
            http_status=cap.http_status,
            available=(cap.http_status is not None and cap.http_status < 500),
            favicon_mmh3=cnt.favicon_mmh3,
            dom_simhash=cnt.dom_simhash,
        )
        self.state.snapshots.setdefault(inp.indicator_id, []).append(snap)
        self.state.monitor_jobs[inp.indicator_id] = {
            "indicator_id": inp.indicator_id,
            "tier": tier,
            "cadence_cron": cron,
            "interval_seconds": interval_s,
            "next_run_at": compute_next_run(now, interval_s).isoformat(),
            "enabled": True,
            "actioned": actioned,
        }
        return tier

    @activity.defn
    async def run_due_monitoring_checks(self, indicator_ids: list[str]) -> list[dict[str, Any]]:
        created_alerts: list[dict[str, Any]] = []
        triage_agent = ChangeTriageAgent(llm_client=self.triage_llm)
        targets = indicator_ids or list(self.state.monitor_jobs.keys())

        for iid in targets:
            history = self.state.snapshots.get(iid, [])
            job = self.state.monitor_jobs.get(iid, {})
            if not history or self.enclave_bridge is None:
                continue
            prev = history[-1]
            url = (
                self.state.bundles[iid].canonical_value
                if iid in self.state.bundles
                else f"http://{prev.domain}"
            )
            cap = await self.enclave_bridge.collect(iid, url, "in-mobile")
            enr = await self.enclave_bridge.enrich(iid, prev.domain)
            pay = analyze_payment(
                site_url=cap.final_url or url,
                dom_html=cap.dom_html,
                visible_text=cap.visible_text,
            )
            curr = MonitorSnapshot(
                indicator_id=iid,
                domain=prev.domain,
                ips=list(enr.ips),
                dns_records={"A": list(enr.ips), "NS": list(enr.nameservers)},
                hosting_provider=enr.hosting_provider or "",
                registrar=enr.registrar or "",
                tls_fingerprint=enr.tls_fingerprint or "",
                content_sha256=hashlib.sha256(cap.dom_html.encode("utf-8")).hexdigest()
                if cap.dom_html
                else "",
                payment_ids=sorted(
                    {v.vpa for v in pay.vpas} | set(pay.bank_accounts) | set(pay.crypto_addresses)
                ),
                http_status=cap.http_status,
                available=(
                    bool(cap.success) and cap.http_status is not None and cap.http_status < 400
                ),
                favicon_mmh3=prev.favicon_mmh3,
                dom_simhash=prev.dom_simhash,
            )
            history.append(curr)
            diff_out = compute_monitor_diff(prev, curr, actioned=bool(job.get("actioned", False)))
            if not diff_out.changed_dimensions:
                continue

            mandated_dicts = [asdict(a) for a in diff_out.mandated_alerts]
            triage = await triage_agent.triage(
                ChangeTriageInput(
                    indicator_id=iid,
                    canonical_value=prev.domain,
                    diff=diff_out.diff,
                    rule_mandated_alerts=mandated_dicts,
                )
            )
            for m in triage.mandated_alerts:
                rec = {
                    "id": hashlib.sha256(
                        f"{iid}:{m['rule_code']}:{datetime.now(UTC).isoformat()}".encode()
                    ).hexdigest()[:16],
                    "indicator_id": iid,
                    "severity": m["severity"],
                    "title": m["title"],
                    "details": {
                        "rule_code": m["rule_code"],
                        "diff": diff_out.diff,
                        "triage_advisory": (
                            triage.advisory.model_dump() if triage.advisory else None
                        ),
                    },
                }
                self.state.alerts.append(rec)
                created_alerts.append(rec)
        return created_alerts


async def analyze_content_kit_with_known(
    **kwargs: Any,
) -> Any:
    return await analyze_content_and_kit(**kwargs)
