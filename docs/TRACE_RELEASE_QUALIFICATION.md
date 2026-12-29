# TRACE Release Qualification Report (Phase 17)

- **Baseline Commit**: `959e06f` (`main`) + Phase 17 verification/hardening changes
- **Qualification UTC**: `2026-12-29T16:59:40Z`
- **Environment**: Disposable Windows Docker Desktop (WSL2) stack (`trace-step0-disposable`: PostgreSQL 16 + `pgvector` @ `0010_bind_capture_refs`, OPA `1.0.0`, Valkey 8, LibreOffice headless inside `trace-api:latest`). Operational `trace-*` containers were not modified.
- **Authoritative Rules**: `docs/.antigravity/rules.md`

## Final Release Verdict

> **Verdict: `CONDITIONAL GO` — Prototype / Hackathon Demo Ready; Site Infrastructure Pending for Production**
>
> - **District/State Production Go-Live**: **NO-GO (HOLD)** until target-site Linux `runsc` enclave isolation (`B1`), Ceph RGW Object Lock (`B2`), hashed local GPU model archives (`B3`), pilot DB audit-chain repair apply & state DR drill (`B4`), multi-node HA failover (`B5`), bare-metal Locust `p95 < 500ms` soak (`B6`), and live Keycloak+Temporal+NATS+Playwright UI qualification without `scripts/b76_worker.py` (`B7.6`) are completed and signed off by site owners.
> - **Functional & Compliance Candidate**: **GO** — `125/126` Section 6.1–6.12 acceptance items `VERIFIED` (only `6.12.8` air-gapped live GPU inference `PENDING`), `E2E-01` (EN & TA) and `E2E-02` joined API/DB/OPA/LibreOffice runs `PASS`, `mypy --strict libs` (55 files) & `mypy libs apps scam-range` (178 files) clean, `ruff` clean (`259` files), `libs/` coverage `86.78%` (`>= 80%`), `OPA 17/17`, `check-licenses 154/154` (0 disallowed), and `eval/run_eval.py` offline 2,000-sample gate `PASS`.

---

## 1. Phase 10 Release Decision Table (Mirrors `docs/phase10_runs.csv`)

| Gate | Profile | Status | Evidence Summary |
|---|---|---|---|
| **B1** | district | **Partial** | OPA `17/17`, `scripts/check-licenses.py` `154/154` (0 disallowed), zone/integrity `6/6`, GitHub CI run `52329433919` (`e41ace3`). Windows lacks `runsc` (gVisor) and local `bandit`/`semgrep`/`gitleaks`/`trivy`/`syft`/`grype`/`cosign` binaries. |
| **B1** | state | **Open** | Requires Linux `runsc` enclave host, Cosign-signed container images, and air-gapped supply-chain scan. |
| **B2** | district | **Partial** | Local WORM layout + Ed25519 manifests + 1-byte tamper detection + RBAC + B4 3/3 SHA-256 reconciliation `PASS`. Production Ceph RGW S3 Object Lock pending target site. |
| **B2** | state | **Open** | Requires production Ceph RGW S3 Object Lock policy and multi-site replication. |
| **B3** | district | **Open** | `eval/run_eval.py` (`offline_deterministic_eval`) `PASS` (`2000` samples). `models/manifest.yaml` keeps `Qwen3-14B`, `Qwen2.5-VL-7B-Instruct`, and `Qwen3-32B` with `weights_sha256: null` fail-closed pending packaged GPU weights. |
| **B3** | state | **Open** | Requires target GPU host with hashed `Qwen3-32B` / `Qwen2.5-VL-7B-Instruct` archives and live `--llm-base-url` evaluation. |
| **B4** | district | **Partial** | Disposable drill `PASS` (`RPO=6.228s <= 900s`, `RTO=23.96s <= 14400s`, `3/3` SHA-256, `pgcrypto` decrypt, `D-F05` 31-row copy repaired `valid=true`, `trace_audit_writer` UPDATE denied). Pilot DB `scripts/repair_audit_chain.py APPLY=1` remains an operator step. |
| **B4** | state | **Open** | Requires operator-approved backup/restore drill and audit-chain verification on target state production cluster. |
| **B5** | state | **Open** | Single-node Windows host cannot validate multi-node HA failover across PostgreSQL, Temporal, NATS JetStream, Valkey, Keycloak, and OpenBao. |
| **B6** | district | **Partial** | 10k XLSX ingest `< 120s` `PASS` (`177.39s` full pytest incl. XLSX gen + duplicate re-upload + lookalikes), extraction `0.971 ms`/complaint (`< 50 ms`), `E2E-01` EN/TA & `E2E-02` `PASS`. Steady-state `GET /v1/indicators/{id}` `p95` = `1622.5 ms` (EN) / `1008.7 ms` (TA) on WSL2 bind-mount (`> 500 ms` NFR); bare-metal Locust pending. |
| **B6** | state | **Open** | Requires bare-metal Linux Locust benchmark (`p95 < 500 ms`) and 10-worker concurrent enclave capture soak. |
| **B7** | district | **Partial** | Joined API `E2E-01` (EN/TA) + `E2E-02` + `test_out01` + `test_phase15_rv01` `5/5 PASS` (real PG + OPA + LibreOffice). Live Keycloak+Temporal+NATS+Playwright UI (`apps/web/live/b76.spec.ts` without `scripts/b76_worker.py` shortcut) pending site stack. |
| **B7** | state | **Open** | Requires full multi-container Keycloak+Temporal+NATS+enclave+Playwright UI qualification without `scripts/b76_worker.py` shortcut. |

---

## 2. Verification, Quality & Performance Gates

### Static Analysis, Tests & Coverage
| Gate | Command / Target | Result |
|---|---|---|
| Lint & Format | `ruff check .` & `ruff format --check .` | **PASS** — `259` files already formatted |
| Strict Types (`libs/*`) | `mypy --strict libs` | **PASS** — `0` issues (`55` source files) |
| Repo Types | `mypy libs apps scam-range` | **PASS** — `0` issues (`178` source files) |
| `libs/*` Test & Coverage | `pytest libs/ --cov=libs --cov-fail-under=80` | **PASS** — `37/37`, **`86.78%`** coverage |
| Frontend Checks | `apps/web`: `npm run typecheck && npm run lint && npm run build` | **PASS** (offline-bundled `noto-sans-tamil`, `ibm-plex-mono`, `inter`, `space-grotesk`) |
| Frontend Unit Tests | `vitest run` (Phase 16 run) | **PASS** — `8/8` files, `31/31` tests |
| Policy Tests | `opa test /policies -v` | **PASS** — `17/17` |
| Supply-Chain Licences | `scripts/check-licenses.py` | **PASS** — `154` packages checked, `0` disallowed |
| Safety/Integrity/Zones | `tests/security/test_safety_integrity_and_zones.py` | **PASS** — `6/6` |
| Offline ML Eval Gate | `eval/run_eval.py` (`eval/reports/eval_report.md`) | **PASS** — `2000` samples (`eval_mode=offline_deterministic_eval`, `classification_eval_mode=rule_baseline`): URL/UPI/Phone P/R `1.0`, role acc `1.0`, macro-F1 `1.0`, `4000/4000` hallucinations rejected, `0` victim leaks |

### Performance & Latency Measurements
| Metric | NFR Target | Measured | Status |
|---|---|---|---|
| Extraction latency | `< 50 ms`/complaint | `0.971 ms`/complaint | **PASS** |
| 10k-row NCRP XLSX ingest | `< 120 s` | `< 120 s` asserted (`177.39 s` full pytest incl. XLSX gen + dup + lookalikes) | **PASS** |
| `OPAClient.check_allow` (pooled) | — | `473.2 ms` → `52.9–70.0 ms` (~8× faster after per-loop `httpx.AsyncClient` pooling in `apps/api/src/trace_api/auth/opa.py`) | **IMPROVED** |
| `GET /v1/indicators/{id}` steady-state `p95` (10 reads) | `< 500 ms` | **`1622.5 ms` (EN)** / **`1008.7 ms` (TA)** on Windows Docker Desktop WSL2 bind-mount (`802.6 ms` observed in earlier low-load sample) | **ABOVE TARGET (WSL2; re-benchmark on bare-metal Linux in B6)** |
| Recovery Point / Recovery Time (`B4` disposable) | `RPO <= 900 s`, `RTO <= 14,400 s` | `RPO = 6.228 s`, `RTO = 23.96 s` (`results/audit_chain_verification_phase11.md`) | **PASS (disposable)** |

### Missing Host CLI Tools (Honest Record)
Not installed on the Windows workstation: `bandit`, `semgrep`, `gitleaks`, `trivy`, `syft`, `grype`, `cosign`, `locust`, `opa` (policy tests executed via `openpolicyagent/opa:1.0.0` container). `scripts/check_release_inputs.py` requires `<release-dir> <targets...>` and remains fail-closed because `models/manifest.yaml` keeps 3 `weights_sha256: null` entries.

---

## 3. Joined End-to-End Verification Transcripts (`E2E-01` & `E2E-02`)

Test suite executed inside `trace-api:latest` attached to isolated `trace-step0-disposable_disp-core-net` (`TRACE_RUN_INTEGRATION_TESTS=1`, `TRACE_SYNTHETIC_RANGE=1`, `TRACE_ENABLE_MOCK_CONNECTORS=1`, `TRACE_FROZEN_CLOCK_UTC=2027-01-01T10:00:00Z`, `TRACE_LIBREOFFICE_BIN=/usr/bin/soffice`):

| Test | Result | Duration | Notes |
|---|---|---|---|
| `test_phase17_joined_e2e_api.py::test_e2e01_joined_api_en_ta_full_lifecycle[en]` | **PASS** | `47.10 s` | `E2E01_READ_P95_MS[en]=1622.5` |
| `test_phase17_joined_e2e_api.py::test_e2e01_joined_api_en_ta_full_lifecycle[ta]` | **PASS** | `44.53 s` | `E2E01_READ_P95_MS[ta]=1008.7` |
| `test_phase17_joined_e2e_api.py::test_e2e02_joined_api_unavailable_blocked_notice` | **PASS** | `26.10 s` | Blocked `409`, 0 artifacts, audit chain valid |
| `test_phase7_verification_notices_exports.py::test_out01_section_c_24_fields_and_insufficient_evidence_states` | **PASS** | `35.47 s` | DB/API/CSV/`openpyxl` XLSX, UTC `Z`, formula neutralization |
| `test_phase7_verification_notices_exports.py::test_phase15_rv01_controls_and_bilingual_libreoffice_drafts` | **PASS** | `30.98 s` | `RV-01`, `python-docx` + LibreOffice `pypdf` EN/TA glyphs, four-eyes |

### `E2E-01` Execution Notes (EN & TA)
- **Live exercised**: `POST /v1/ingest/batches` (real CSV upload, `victim@demo` excluded from `indicator`), Ed25519-signed `WORMStore` capture (`screenshot_desktop` + `dom_html` + `manifest`) verified via `enclave_job` receipt, `GET /v1/indicators/{id}` (`final_url`, `domain_age_days=30`, `hosting_provider="Fixture Host"`, `blacklist_status="not_found"`, `blacklist_source="Fixture intelligence feed"`, `payment_gateway="Not Identified"`, `red_flag_percentage=60.0`, `raw_red_flag_percentage=50.0`, `risk_level="high"`, `ai_confidence=0.80`, `evidence_available=True`, `captured_at="2027-01-01T10:00:00Z"`), Pending `POST /v1/actions/{id}/notice` blocked (`409`, `0` `Action`/`Document` rows), `POST /v1/verifications` (`confirmed`, `job_recruitment_scam`, EN & TA remarks), `GET /v1/exports?format=csv` & `xlsx` parity, `POST /v1/actions/{id}/notice` (`201`, `pdf_engine="libreoffice"`), independent `python-docx` (`"DRAFT"` + `"வரைவு"` for TA + `comp_ref` + `shot.sha256` + remarks) & `pypdf` (Tamil Unicode block `\u0b80–\u0bff` verified for TA), four-eyes (`403` verifier self-approval, `200` independent `legal_reviewer`), `compute_monitor_diff` (+6h payment rotation), `GET /v1/audit?limit=5`, `GET /v1/audit/verify-chain` (`valid=True`), and `AuditService.verify_chain()` (`valid=True`).
- **Simulated inside API-only test (explicitly disclosed)**: No live `worker-core`/`worker-enclave`/Temporal/Keycloak browser runs inside `test_phase17_joined_e2e_api.py`. Steps 4–7 write the signed `WORMStore` capture, `dom_html`, `Observation` fixtures, `enclave_job` receipt, and `workflow_operation` transitions (`queued` → `review` → `completed`). Live Chromium `scam-range` capture (`CA01_LIVE_OK`) was verified separately in Phase 13b, full QR/OCR/16-flag payment analysis in Phase 13 (`test_ws_c`), graph edges in Phase 13b/14, Temporal schedule restart replay in Phase 16 (`test_mo01_mo02_schedule_restart_exports_and_phase14_sql`), and rendered UI parity in `phase16_dashboard_and_i18n.test.tsx`.
- **`scripts/b76_worker.py` shortcut caveat**: The existing helper `scripts/b76_worker.py` hardcodes `ALLOWED` lab paths and returns `EnrichResult(source="lab")` rather than invoking the production enclave collector/enricher pipeline. Replacing it in live `apps/web/live/b76.spec.ts` remains part of `B7.6` site qualification.

### `E2E-02` Execution Notes
- `POST /v1/ingest/batches` with `trace-unavailable.test` → `F01_UNAVAILABLE` capture row → `GET /v1/indicators/{id}` asserts `evidence_available=False`, `risk_level="unknown"`, `red_flag_percentage=None`, `suspicious_payment_indicator="Unknown"`, `human_verification_status="pending"`, `failure_code="F01_UNAVAILABLE"` → `POST /v1/actions/{id}/notice` returns `409` with `0` `Action`/`Document` rows → `AuditService.verify_chain().valid == True`.

---

## 4. Section 6.1–6.12 Proof Links (126 Items)

Full item-by-item checkboxes reside in [TRACE_COMPLETION_TRACKER.md](TRACE_COMPLETION_TRACKER.md).

| Section | Items | Verified | Pending | Primary Proof Suite(s) |
|---|---:|---:|---:|---|
| 6.1 Dashboard (`DS-01`) | 7 | 7 | 0 | `apps/api/tests/test_ds01_dashboard.py`, `apps/web/src/__tests__/phase16_dashboard_and_i18n.test.tsx` |
| 6.2 Upload & Intake (`UP-01/02`) | 5 | 5 | 0 | `test_phase12_intake_attribution_registry.py`, `test_phase2_benchmark.py` |
| 6.3 Extraction & Attribution (`IN-01/02`) | 10 | 10 | 0 | `test_phase12_intake_attribution_registry.py`, `test_extract_and_properties.py`, `eval/run_eval.py` |
| 6.4 Registry & Graph (`GR-01/02`) | 11 | 11 | 0 | `test_phase13b_pending_items.py`, `test_phase14_ai_graph_scoring.py`, `test_b74_graph_review.py` |
| 6.5 Capture & Evidence (`CA-01..03`) | 10 | 10 | 0 | Phase 13b live `CA01_LIVE_OK`, `test_ws_a`, `test_capture_compliance.py`, `test_phase4_evidence_api.py` |
| 6.6 Domain & TI (`EN-01`, `TI-01`) | 7 | 7 | 0 | `test_phase13_live`, `test_en01`, `test_ti01`, `test_connectors.py` |
| 6.7 Payment & Risk (`PA-01/02`, `RS-01/02`) | 15 | 15 | 0 | `test_ws_c`, `test_phase13b_pending_items.py`, `test_phase14_ai_graph_scoring.py`, `test_phase5_scoring_api.py` |
| 6.8 Human Review (`RV-01`) | 12 | 12 | 0 | `test_phase15_rv01_controls_and_bilingual_libreoffice_drafts`, `test_phase11_safety_gates.py` |
| 6.9 Consolidated Record & Exports (`OUT-01`) | 10 | 10 | 0 | `test_out01_section_c_24_fields_and_insufficient_evidence_states`, `phase16_dashboard_and_i18n.test.tsx` |
| 6.10 Notice Drafts (`NO-01/02`) | 17 | 17 | 0 | `test_no02_blocked_notice_states_return_non_200`, `test_phase15_rv01`, `test_e2e01_joined_api_en_ta_full_lifecycle` |
| 6.11 Periodic Monitoring (`MO-01/02`) | 12 | 12 | 0 | `test_phase16_monitoring_acceptance.py`, `test_mon_pairs.py`, `test_mo01_mo02_schedule_restart_exports_and_phase14_sql` |
| 6.12 Configuration & Safety (`CF-01`) | 10 | 9 | 1 | `test_cf01_five_dynamic_extensions_and_historical_isolation` (`6.12.8` **PENDING** GPU weights `B3`) |
| **Total** | **126** | **125** | **1** | |

---

## 5. Defects Caught & Fixed During Phase 17

1. **Canonical category validation drift in `test_phase7_verification_notices_exports.py`**: Phase 16 fixed `verification_notices.py` to enforce `config/categories.yaml` (`job_recruitment_scam`), exposing 7 legacy `"job_offer_fraud"` literals in `test_phase7_verification_notices_exports.py`. Updated to `"job_recruitment_scam"`; `test_out01` and `test_phase15_rv01` pass.
2. **`OPAClient` connection setup overhead (`apps/api/src/trace_api/auth/opa.py`)**: Replaced per-request `httpx.AsyncClient` creation with a `weakref.WeakKeyDictionary[AbstractEventLoop, httpx.AsyncClient]` pool while preserving strict fail-closed semantics. Cut OPA round-trip latency from `473.2 ms` → `52.9–70.0 ms` (~8× faster).
3. **`E2E-01` test harness alignment (`apps/api/tests/test_phase17_joined_e2e_api.py`)**: Exercised full production guardrails (`workflow_operation` `queued` → `review` → `completed`, signed `dom_html` + `enclave_job` manifest verification, `registrar_abuse_email` RDAP resolution avoiding `.invalid` block, `/v1/audit` + `/v1/audit/verify-chain`).

---

## 6. Required Owner Actions Before State Production Go-Live

1. **B1 (`runsc` & Supply Chain)**: Deploy Linux enclave with gVisor (`--runtime=runsc`), run full `bandit`/`semgrep`/`gitleaks`/`trivy`/`syft`/`grype` + Cosign signing on release tags, and verify air-gapped image verification.
2. **B2 (Ceph RGW Object Lock)**: Provision WORM S3 Object Lock buckets and confirm retention/legal-hold compliance policy + replication.
3. **B3 (Local GPU Models)**: Package approved `Qwen3-14B`, `Qwen2.5-VL-7B-Instruct`, and `Qwen3-32B` weights via `scripts/package_model.sh`, record real SHA-256 hashes & reviewer sign-off in `models/manifest.yaml`, and execute `eval/run_eval.py --llm-base-url ...` with external egress disabled (`6.12.8`).
4. **B4 (Pilot Repair & State DR)**: Operator runs `scripts/repair_audit_chain.py` with `APPLY=1` on the pilot DB (post-snapshot) and completes a state production backup/restore drill.
5. **B5 (State HA)**: Execute multi-node failover tests across PostgreSQL, Temporal, NATS JetStream, Valkey, Keycloak, and OpenBao on independent failure domains.
6. **B6 (Bare-Metal Load)**: Run `tests/load/locustfile.py` against bare-metal Linux (confirm `GET /v1/indicators/{id}` `p95 < 500 ms`; optimize whitelist YAML caching if still elevated) and 10-worker enclave capture soak.
7. **B7.6 (Live Multi-Container UI)**: Execute `apps/web/live/b76.spec.ts` against live Keycloak + Temporal + NATS + production `worker-core` & `worker-enclave` (removing `scripts/b76_worker.py` shortcut).
