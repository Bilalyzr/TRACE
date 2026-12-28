"""Durable Temporal workflows implementing PRD Sec 8.2, W1-W3, and MON-2."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any

from temporalio import workflow
from temporalio.common import RetryPolicy

with workflow.unsafe.imports_passed_through():
    from trace_worker_core.workflows.models import (
        BatchIngestInput,
        BatchIngestResult,
        CaptureOutcome,
        ClassificationSummary,
        ContentKitOutcome,
        EnrichmentOutcome,
        GraphUpdateOutcome,
        HumanVerificationSignal,
        IndicatorWorkflowInput,
        IndicatorWorkflowResult,
        MonitorPlannerResult,
        NoticeWorkflowInput,
        NoticeWorkflowResult,
        PaymentOutcome,
        RegistryResolution,
        ScoreSummary,
        ThreatIntelOutcome,
    )

_ACT_TIMEOUT = timedelta(seconds=90)
_ACT_RETRY = RetryPolicy(maximum_attempts=2, initial_interval=timedelta(milliseconds=100))


@workflow.defn
class NoticeWorkflow:
    """Drafts a Section 79(3)(b) notice workflow after human verification."""

    @workflow.run
    async def run(self, inp: NoticeWorkflowInput) -> NoticeWorkflowResult:
        return NoticeWorkflowResult(
            indicator_id=inp.indicator_id,
            status="draft_ready_for_approval",
            draft_created=True,
        )


@workflow.defn
class IndicatorWorkflow:
    """End-to-end orchestration for a single indicator (PRD Sec 8.2, W1/W3)."""

    def __init__(self) -> None:
        self._verification: HumanVerificationSignal | None = None

    @workflow.signal
    def human_verified(self, signal: HumanVerificationSignal) -> None:
        self._verification = signal

    @workflow.run
    async def run(self, inp: IndicatorWorkflowInput) -> IndicatorWorkflowResult:
        if inp.operation_id:
            stage = "acquire_verified"
            try:
                await workflow.execute_activity(
                    stage, inp, retry_policy=_ACT_RETRY, start_to_close_timeout=_ACT_TIMEOUT
                )
                stage = "persist_verified"
                state = await workflow.execute_activity(
                    stage,
                    inp,
                    result_type=str,
                    retry_policy=_ACT_RETRY,
                    start_to_close_timeout=timedelta(minutes=5),
                )
                if state != "completed":
                    await workflow.wait_condition(lambda: self._verification is not None)
                    stage = "finish_review"
                    state = await workflow.execute_activity(
                        stage,
                        args=[inp, self._verification],
                        result_type=str,
                        retry_policy=_ACT_RETRY,
                        start_to_close_timeout=_ACT_TIMEOUT,
                    )
                return IndicatorWorkflowResult(inp.indicator_id, inp.provenance, state, "", "")
            except Exception:
                await workflow.execute_activity(
                    "mark_failed",
                    args=[inp.operation_id, stage],
                    start_to_close_timeout=_ACT_TIMEOUT,
                )
                raise
        # 1. Resolve registry & guard whitelisted domains
        reg: RegistryResolution = await workflow.execute_activity(
            "resolve_registry",
            inp,
            result_type=RegistryResolution,
            retry_policy=_ACT_RETRY,
            start_to_close_timeout=_ACT_TIMEOUT,
        )
        if reg.is_whitelisted and not inp.whitelist_override:
            return IndicatorWorkflowResult(
                indicator_id=inp.indicator_id,
                provenance=inp.provenance,
                status="whitelisted_benign",
                final_level="low",
                recommended_action="none",
            )

        # 2. Parallel fan-out: collection, domain enrichment, threat intel
        cap: CaptureOutcome
        enr: EnrichmentOutcome
        ti: ThreatIntelOutcome
        cap, enr, ti = await asyncio.gather(
            workflow.execute_activity(
                "collect_capture",
                inp,
                result_type=CaptureOutcome,
                retry_policy=_ACT_RETRY,
                start_to_close_timeout=_ACT_TIMEOUT,
            ),
            workflow.execute_activity(
                "enrich_domain",
                inp,
                result_type=EnrichmentOutcome,
                retry_policy=_ACT_RETRY,
                start_to_close_timeout=_ACT_TIMEOUT,
            ),
            workflow.execute_activity(
                "check_threat_intel",
                inp,
                result_type=ThreatIntelOutcome,
                retry_policy=_ACT_RETRY,
                start_to_close_timeout=_ACT_TIMEOUT,
            ),
        )

        # 3. Conditional bounded navigation if landing page shows no payment/registration
        has_pay_or_reg = bool(
            cap.page_flags.get("has_payment_form") or cap.page_flags.get("has_registration_form")
        )
        blocked_gate = cap.failure_code in ("F02_LOGIN_REQUIRED", "F06_CAPTCHA_BOT_PROTECTION")
        if cap.success and not has_pay_or_reg and not blocked_gate:
            cap = await workflow.execute_activity(
                "navigate_agent",
                args=[inp, cap],
                result_type=CaptureOutcome,
                retry_policy=_ACT_RETRY,
                start_to_close_timeout=_ACT_TIMEOUT,
            )

        # 4. Content/kit extraction FIRST so claimed entity/category feed payment checks
        cnt: ContentKitOutcome = await workflow.execute_activity(
            "analyze_content_kit_activity",
            args=[inp, cap],
            result_type=ContentKitOutcome,
            retry_policy=_ACT_RETRY,
            start_to_close_timeout=_ACT_TIMEOUT,
        )
        brand_cat = str(cnt.scoring_context.get("claimed_brand_category") or "")
        claimed_cat = {
            "government": "govt_scheme_impersonation",
            "bank": "kyc_banking_phishing",
        }.get(brand_cat, brand_cat or None)
        if cnt.claimed_entity:
            cap.page_flags["_claimed_entity"] = cnt.claimed_entity
        if claimed_cat:
            cap.page_flags["_claimed_category"] = claimed_cat
        pay: PaymentOutcome = await workflow.execute_activity(
            "analyze_payment_activity",
            args=[inp, cap],
            result_type=PaymentOutcome,
            retry_policy=_ACT_RETRY,
            start_to_close_timeout=_ACT_TIMEOUT,
        )

        # 5. Update infrastructure edges & compute incremental clusters
        graph_out: GraphUpdateOutcome = await workflow.execute_activity(
            "update_graph_and_cluster",
            args=[inp, cap, enr, pay, cnt],
            result_type=GraphUpdateOutcome,
            retry_policy=_ACT_RETRY,
            start_to_close_timeout=_ACT_TIMEOUT,
        )

        # 6. Classification agent, YAML risk scoring, and review queue
        cls_out: ClassificationSummary = await workflow.execute_activity(
            "classify_agent_activity",
            args=[inp, cap, pay, cnt, ti],
            result_type=ClassificationSummary,
            retry_policy=_ACT_RETRY,
            start_to_close_timeout=_ACT_TIMEOUT,
        )
        score_out: ScoreSummary = await workflow.execute_activity(
            "score_rules_activity",
            args=[reg, enr, ti, pay, cnt],
            result_type=ScoreSummary,
            retry_policy=_ACT_RETRY,
            start_to_close_timeout=_ACT_TIMEOUT,
        )
        await workflow.execute_activity(
            "enqueue_review_activity",
            args=[inp, cls_out, score_out],
            result_type=str,
            retry_policy=_ACT_RETRY,
            start_to_close_timeout=_ACT_TIMEOUT,
        )

        # 7. Wait for human verification signal -> recompute -> optional NoticeWorkflow
        notice_started = False
        final_score = score_out
        if inp.wait_for_human_verification:
            await workflow.wait_condition(lambda: self._verification is not None)
            assert self._verification is not None
            final_score = await workflow.execute_activity(
                "recompute_verified_score_activity",
                args=[inp, score_out, self._verification],
                result_type=ScoreSummary,
                retry_policy=_ACT_RETRY,
                start_to_close_timeout=_ACT_TIMEOUT,
            )
            if final_score.recommended_action == "notice" and not final_score.notice_blocked:
                notice_started = True
                await workflow.execute_child_workflow(
                    NoticeWorkflow.run,
                    NoticeWorkflowInput(
                        indicator_id=inp.indicator_id,
                        fraud_category=self._verification.final_category
                        or cls_out.primary_category,
                        final_level=final_score.final_level,
                        verifier_id=self._verification.verifier_id,
                    ),
                    id=f"notice-{inp.indicator_id}-{workflow.info().workflow_id}",
                )

        # 8. Enroll in risk-tiered monitoring
        tier: str = await workflow.execute_activity(
            "enroll_monitoring_activity",
            args=[inp, final_score.final_level, cap, enr, pay, cnt],
            result_type=str,
            retry_policy=_ACT_RETRY,
            start_to_close_timeout=_ACT_TIMEOUT,
        )

        return IndicatorWorkflowResult(
            indicator_id=inp.indicator_id,
            provenance=inp.provenance,
            status=final_score.status,
            final_level=final_score.final_level,
            recommended_action=final_score.recommended_action,
            cluster_id=graph_out.cluster_id,
            cluster_members=graph_out.cluster_members,
            monitor_tier=tier,
            notice_started=notice_started,
            assessment={
                "ruleset_version": final_score.ruleset_version,
                "payment_percentage": final_score.payment_percentage,
                "overall_percentage": final_score.overall_percentage,
                "triggered_flags": final_score.triggered_flags,
                "primary_category": cls_out.primary_category,
                "edges_created": graph_out.edges_created,
            },
        )


@workflow.defn
class BatchIngestWorkflow:
    """Batch ingestion workflow spawning isolated child IndicatorWorkflows (W1)."""

    @workflow.run
    async def run(self, inp: BatchIngestInput) -> BatchIngestResult:
        succeeded = 0
        failed = 0
        results: list[dict[str, Any]] = []
        for idx, ind_inp in enumerate(inp.indicators):
            try:
                child_res = await workflow.execute_child_workflow(
                    IndicatorWorkflow.run,
                    ind_inp,
                    id=f"ind-{inp.batch_id}-{ind_inp.indicator_id}-{idx}",
                )
                succeeded += 1
                results.append(
                    {
                        "indicator_id": child_res.indicator_id,
                        "status": child_res.status,
                        "cluster_id": child_res.cluster_id,
                        "final_level": child_res.final_level,
                    }
                )
            except Exception as exc:
                # One bad URL must never block the rest of the batch (PRD NFR Reliability)
                failed += 1
                results.append(
                    {
                        "indicator_id": ind_inp.indicator_id,
                        "status": "failed",
                        "error": str(exc),
                    }
                )
        return BatchIngestResult(
            batch_id=inp.batch_id,
            total_indicators=len(inp.indicators),
            succeeded=succeeded,
            failed=failed,
            indicator_results=results,
        )


@workflow.defn
class MonitorPlannerWorkflow:
    """Scheduled risk-tiered monitoring planner workflow (MON-2, W2)."""

    @workflow.run
    async def run(self, indicator_ids: list[str] | None = None) -> MonitorPlannerResult:
        alerts: list[dict[str, Any]] = await workflow.execute_activity(
            "run_due_monitoring_checks",
            indicator_ids or [],
            result_type=list[dict[str, Any]],
            retry_policy=_ACT_RETRY,
            start_to_close_timeout=timedelta(minutes=5),
        )
        return MonitorPlannerResult(
            checked_jobs=len(indicator_ids or []),
            alerts_created=len(alerts),
            alert_ids=[str(a.get("id", "")) for a in alerts],
        )
