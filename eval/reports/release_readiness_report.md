# TRACE Phase 9 Release-Readiness Verification Report

Generated: `2026-12-20`

## Gate Summary

| Verification Gate | Command / Tool | Observed Result | Status |
| --- | --- | --- | :---: |
| Python Lint & Format | `uv run ruff check .` / `ruff format --check .` | 0 errors across 176 files | PASS |
| Python Typecheck | `uv run mypy libs apps scam-range` | 0 errors across 141 source files | PASS |
| Unit Tests + Coverage (`libs/*`) | `uv run pytest --cov=libs` | `56 passed, 10 skipped`; **`91%` total coverage** (`3218` stmts, target ≥ 80%) | PASS |
| Golden Dataset Eval (2,000 samples) | `uv run python eval/run_eval.py` | `gate_passed: true` (EN/TA/Mixed F1 `1.0`, URL/domain P/R `1.0/1.0`, UPI P `1.0`, Phone P `1.0`, Role Acc `1.0`, Victim→Suspect err `0.0`, Macro-F1 `1.0`, Hallucination rej `1.0`, Victim leaks `0`) | PASS |
| Security, Guardrail & Integrity Suite | `uv run pytest tests/security -v` | `5 passed` (non-GET/body block + APK quarantine, byte/manifest/audit tamper detection, whitelist override policy, compose network isolation) | PASS |
| Extraction Throughput NFR | `uv run python tests/load/run_extract_perf.py` | `3.101 ms / complaint` (`1000` narratives, `4667` hits; target `< 50 ms`) | PASS |
| Licence Compliance | `uv run python scripts/check-licenses.py` | `150 packages checked, 0 disallowed` | PASS |
| Web Lint, Typecheck, Vitest & Build | `apps/web` (`npm run lint/typecheck/test/build`) | 0 lint/type errors, `9/9` Vitest tests, Vite build clean | PASS |
| Web Playwright E2E (EN + TA) | `npx playwright test` | `2 passed` (EN `3.7s`, TA `3.7s`) | PASS |
| External CI Scanners (Semgrep, Bandit, Gitleaks, Trivy, Syft/Grype, Cosign, ZAP) | `.github/workflows/ci.yml`, `sign-and-release.yml`, `scripts/zap-baseline.ps1` | Configured for PR/tag execution in CI (not executed locally on dev host) | CONFIGURED |

## Notes
- 10 pytest cases skipped on host require `TRACE_RUN_INTEGRATION_TESTS=1` / live enclave containers (`mitmproxy-guard`, `clamav`, `scam-range`, Postgres, OPA). Phases 4–7 API integration tests passed inside `trace-api-1` in Phase 7 (`8 passed`).
- Pilot roadmap for Fraud Classification Macro-F1 targets ≥ `0.85` on real annotated TN CCW narratives exported via `GET /v1/eval/export-corrections`.
- Full evaluation report artifacts: [eval_report.md](file:///c:/Users/moham/Downloads/TRACE/eval/reports/eval_report.md) and [eval_report.html](file:///c:/Users/moham/Downloads/TRACE/eval/reports/eval_report.html).
