"""Phase 6 Verification Gate: Temporal Workflow E2E on Scam Range #14 + Monitoring Diff/Alerts."""

from __future__ import annotations

import base64
import os
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from scam_range.assets import generate_cluster_favicon_png
from scam_range.pages import CLUSTER_MERCHANT_ID, CLUSTER_VPA, render_site_14_cluster
from temporalio.client import Client
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker
from trace_worker_core.monitoring import (
    MonitorSnapshot,
    compute_monitor_diff,
    export_alerts_csv,
    export_alerts_xlsx,
    tier_schedule_for_level,
)
from trace_worker_core.workflows import (
    TASK_QUEUE,
    BatchIngestInput,
    BatchIngestWorkflow,
    CoreWorkflowActivities,
    HumanVerificationSignal,
    IndicatorWorkflow,
    IndicatorWorkflowInput,
    InMemoryGraphState,
    MonitorPlannerWorkflow,
    NoticeWorkflow,
)
from trace_worker_core.workflows.models import (
    CaptureOutcome,
    EnrichmentOutcome,
    RegistryResolution,
)


class _ScamRange14Bridge:
    """Deterministic Enclave bridge backed by Scam Range #14 sites, mutable for monitoring."""

    def __init__(self) -> None:
        self.vpa_override: dict[str, str] = {}
        self.status_override: dict[str, int] = {}

    async def collect(self, indicator_id: str, url: str, egress_profile: str) -> CaptureOutcome:
        if "fail-url" in url:
            raise RuntimeError("Simulated dead URL")
        variant = indicator_id
        html = render_site_14_cluster(variant, f"Apex {variant}", "Double capital in 14 days.")
        vpa = self.vpa_override.get(indicator_id, CLUSTER_VPA)
        if indicator_id in self.vpa_override:
            html = html.replace(CLUSTER_VPA, vpa)
        js = (
            f"window.TRACE_CHECKOUT = {{ merchantId: '{CLUSTER_MERCHANT_ID}', vpa: '{vpa}' }};"
        ).encode()
        fav_b64 = base64.b64encode(generate_cluster_favicon_png()).decode("ascii")
        http_status = self.status_override.get(indicator_id, 200)
        return CaptureOutcome(
            success=(http_status < 500),
            final_url=url,
            http_status=http_status,
            dom_html=html,
            visible_text=f"Apex {variant} {CLUSTER_MERCHANT_ID} {vpa}",
            title=f"Apex {variant}",
            page_flags={"has_payment_form": True},
            favicon_b64=fav_b64,
            js_blobs_b64=[base64.b64encode(js).decode("ascii")],
            evidence_ids=[f"evd-shot-{indicator_id}", f"evd-dom-{indicator_id}"],
        )

    async def enrich(self, indicator_id: str, domain: str) -> EnrichmentOutcome:
        return EnrichmentOutcome(
            domain=domain,
            ips=["198.51.100.42"],
            nameservers=["ns1.apex-scam-host.invalid"],
            cdn_providers=[],
            created_at=(datetime.now(UTC) - timedelta(days=5)).isoformat(),
        )


def _register_activities(acts: CoreWorkflowActivities) -> list[Callable[..., Any]]:
    return [
        acts.resolve_registry,
        acts.collect_capture,
        acts.enrich_domain,
        acts.check_threat_intel,
        acts.navigate_agent,
        acts.analyze_payment_activity,
        acts.analyze_content_kit_activity,
        acts.update_graph_and_cluster,
        acts.classify_agent_activity,
        acts.score_rules_activity,
        acts.enqueue_review_activity,
        acts.recompute_verified_score_activity,
        acts.enroll_monitoring_activity,
        acts.run_due_monitoring_checks,
    ]


@pytest.mark.asyncio
async def test_temporal_e2e_cluster14_and_monitoring_mutation() -> None:
    bridge = _ScamRange14Bridge()
    state = InMemoryGraphState()
    # Pre-register a whitelisted benign indicator to verify W1 step 1 stops gracefully
    state.registry["wl-sbi"] = RegistryResolution(
        indicator_id="wl-sbi",
        canonical_value="https://sbi.co.in",
        registry_status="whitelisted_benign",
        is_whitelisted=True,
    )
    acts = CoreWorkflowActivities(enclave_bridge=bridge, state=state)
    address = os.getenv("TRACE_TEST_TEMPORAL_ADDRESS")
    environment = (
        WorkflowEnvironment.from_client(await Client.connect(address))
        if address
        else await WorkflowEnvironment.start_time_skipping()
    )

    async with (
        environment as env,
        Worker(
            env.client,
            task_queue=TASK_QUEUE,
            workflows=[
                BatchIngestWorkflow,
                IndicatorWorkflow,
                MonitorPlannerWorkflow,
                NoticeWorkflow,
            ],
            activities=_register_activities(acts),
        ),
    ):
        # 1. Verify whitelisted domain exits early cleanly
        wl_res = await env.client.execute_workflow(
            IndicatorWorkflow.run,
            IndicatorWorkflowInput(
                indicator_id="wl-sbi",
                url_or_value="https://sbi.co.in",
                wait_for_human_verification=False,
            ),
            id="wf-wl-sbi",
            task_queue=TASK_QUEUE,
        )
        assert wl_res.status == "whitelisted_benign"

        # 2. Execute IndicatorWorkflow across linked Scam Range #14 sites a, b, c
        for slug in ("14-cluster-a", "14-cluster-b", "14-cluster-c"):
            handle = await env.client.start_workflow(
                IndicatorWorkflow.run,
                IndicatorWorkflowInput(
                    indicator_id=slug,
                    url_or_value=f"http://scam-range:8099/sites/{slug}",
                    provenance="manual" if slug == "14-cluster-a" else "batch",
                    wait_for_human_verification=True,
                ),
                id=f"wf-{slug}",
                task_queue=TASK_QUEUE,
            )
            # Send Temporal Signal human_verified once queued for review
            await handle.signal(
                IndicatorWorkflow.human_verified,
                HumanVerificationSignal(
                    verifier_id="usr-sup-1",
                    decision="confirmed",
                    final_category="investment_trading_scam",
                ),
            )
            res = await handle.result()
            assert res.status == "verified:confirmed"
            assert res.cluster_id is not None

        # Confirm all 3 linked #14 sites clustered into ONE single cluster
        cid_a = state.cluster_map["14-cluster-a"]
        assert state.cluster_map["14-cluster-b"] == cid_a
        assert state.cluster_map["14-cluster-c"] == cid_a
        assert set(state.bundles.keys()) == {"14-cluster-a", "14-cluster-b", "14-cluster-c"}
        assert "14-cluster-a" in state.monitor_jobs

        # 3. Verify BatchIngestWorkflow isolates one failing URL without failing batch
        batch_res = await env.client.execute_workflow(
            BatchIngestWorkflow.run,
            BatchIngestInput(
                batch_id="batch-p6",
                indicators=[
                    IndicatorWorkflowInput(
                        indicator_id="bad-1",
                        url_or_value="http://fail-url.invalid",
                        wait_for_human_verification=False,
                    ),
                    IndicatorWorkflowInput(
                        indicator_id="wl-sbi",
                        url_or_value="https://sbi.co.in",
                        wait_for_human_verification=False,
                    ),
                ],
            ),
            id="wf-batch-p6",
            task_queue=TASK_QUEUE,
        )
        assert batch_res.total_indicators == 2
        assert batch_res.succeeded == 1
        assert batch_res.failed == 1

        # 4. Mutate 14-cluster-a VPA and run MonitorPlannerWorkflow -> alert generated
        bridge.vpa_override["14-cluster-a"] = "rotatedmule77@okaxis"
        mon_res = await env.client.execute_workflow(
            MonitorPlannerWorkflow.run,
            ["14-cluster-a"],
            id="wf-monitor-p6",
            task_queue=TASK_QUEUE,
        )
        assert mon_res.alerts_created >= 1
        assert any(a["details"]["rule_code"] == "MON_PAYMENT_ID_CHANGED" for a in state.alerts)
        assert "payment_identifiers" in state.alerts[-1]["details"]["diff"]


def test_monitoring_tiers_post_notice_takedown_reappearance_and_exports() -> None:
    assert tier_schedule_for_level("critical")[1] == "0 */6 * * *"
    assert tier_schedule_for_level("high")[1] == "0 2 * * *"
    assert tier_schedule_for_level("medium")[1] == "0 3 * * 1"
    assert tier_schedule_for_level("low", actioned=True)[0] == "actioned"

    t0 = datetime(2026, 12, 19, 10, 0, tzinfo=UTC)
    t1 = datetime(2026, 12, 20, 4, 0, tzinfo=UTC)
    prev = MonitorSnapshot(
        indicator_id="ind-1",
        domain="apex-old.invalid",
        captured_at=t0,
        payment_ids=["apexcollect99@ybl"],
        http_status=200,
        available=True,
        favicon_mmh3=998877,
    )
    down = MonitorSnapshot(
        indicator_id="ind-1",
        domain="apex-old.invalid",
        captured_at=t1,
        payment_ids=["apexcollect99@ybl"],
        http_status=404,
        available=False,
        favicon_mmh3=998877,
    )
    td_diff = compute_monitor_diff(prev, down, actioned=True, notice_issued_at=t0)
    assert td_diff.time_to_takedown_hours == pytest.approx(18.0, abs=0.01)
    assert any(a.rule_code == "MON_POST_NOTICE_TAKEDOWN" for a in td_diff.mandated_alerts)

    reappeared = MonitorSnapshot(
        indicator_id="ind-new",
        domain="apex-reborn.invalid",
        captured_at=t1,
        payment_ids=["apexcollect99@ybl"],
        favicon_mmh3=998877,
    )
    reapp_diff = compute_monitor_diff(
        reappeared,
        reappeared,
        known_actioned_fingerprints=[
            {
                "domain": "apex-old.invalid",
                "payment_ids": ["apexcollect99@ybl"],
                "favicon_mmh3": 998877,
            }
        ],
    )
    assert any(a.rule_code == "MON_REAPPEARANCE_NEW_DOMAIN" for a in reapp_diff.mandated_alerts)

    csv_bytes = export_alerts_csv([{"id": "1", "severity": "critical", "title": "Alert 1"}])
    xlsx_bytes = export_alerts_xlsx([{"id": "1", "severity": "critical", "title": "Alert 1"}])
    assert b"Alert 1" in csv_bytes
    assert xlsx_bytes[:2] == b"PK"
