"""Locust Load & Performance Test Suite for TRACE (Phase 9, PRD NFR Targets).

Targets:
- Batch ingest 10k rows < 2 min (scale 50k complaints / 5k URLs)
- Deterministic extraction < 50 ms / complaint
- API read endpoints p95 < 500 ms under concurrent analyst load
- 10 parallel enclave capture workers maintaining 30-90 s/URL with graceful timeouts

Run:
  locust -f tests/load/locustfile.py --host http://localhost:8000 --headless -u 20 -r 5 -t 60s
"""

from __future__ import annotations

import os

from locust import HttpUser, between, task


class AnalystUser(HttpUser):
    """Simulates concurrent cyber patrolling analysts reading queue, KPIs, and alerts."""

    wait_time = between(0.5, 2.0)

    def on_start(self) -> None:
        token = os.environ.get("TRACE_LOADTEST_BEARER_TOKEN", "")
        self.headers = {"Authorization": f"Bearer {token}"} if token else {}

    @task(4)
    def list_review_queue(self) -> None:
        self.client.get(
            "/v1/indicators?sort_by=risk&limit=50",
            headers=self.headers,
            name="/v1/indicators [queue]",
        )

    @task(2)
    def view_unit_kpis(self) -> None:
        self.client.get("/v1/metrics/kpi", headers=self.headers, name="/v1/metrics/kpi")

    @task(2)
    def list_alerts(self) -> None:
        self.client.get("/v1/alerts", headers=self.headers, name="/v1/alerts")

    @task(1)
    def health_check(self) -> None:
        self.client.get("/healthz", name="/healthz")


class EnclaveLookupUser(HttpUser):
    """Simulates concurrent ad-hoc lookup submissions across 10 worker slots."""

    wait_time = between(1.0, 3.0)

    def on_start(self) -> None:
        token = os.environ.get("TRACE_LOADTEST_BEARER_TOKEN", "")
        self.headers = {"Authorization": f"Bearer {token}"} if token else {}

    @task(1)
    def submit_lookup(self) -> None:
        self.client.post(
            "/v1/indicators/lookup",
            json={"value": "https://scam-range:8099/sites/01-investment", "provenance": "manual"},
            headers=self.headers,
            name="/v1/indicators/lookup",
        )
