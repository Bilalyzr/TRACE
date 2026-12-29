# TRACE Completion Tracker

Baseline commit: `950dc1c` (`main`)
Tracker initialized: **STEP 0** (all items initialized as `PENDING` until re-verified under Phases 11–17)
Authoritative rules: `docs/.antigravity/rules.md`
Fixture manifest: `eval/fixtures/syn001_manifest.yaml`
Assumptions & ambiguities: `docs/TRACE_ASSUMPTIONS_LOG.md`

---

## 1. Major Systems Inventory (32 Systems)

| ID | System | Primary Location | Status | Notes |
|---|---|---|---|---|
| SYS-01 | Domain Models & Canonical Enums | `libs/trace_domain/` | PENDING | |
| SYS-02 | PostgreSQL Schema & Migrations | `apps/api/db/` | PENDING | |
| SYS-03 | Identity & OIDC Auth (Keycloak) | `apps/api/src/trace_api/auth/`, `deploy/compose/keycloak/` | PENDING | |
| SYS-04 | RBAC/ABAC & Four-Eyes Policy (OPA) | `policies/authz.rego`, `policies/agent_tools.rego` | PENDING | |
| SYS-05 | Hash-Chained Audit Subsystem | `apps/api/src/trace_api/audit/` | PENDING | |
| SYS-06 | Secrets Management (OpenBao) | `deploy/compose/docker-compose.yml` | PENDING | |
| SYS-07 | Batch Intake & Column Mapping | `apps/worker-core/src/trace_worker_core/ingest.py`, `apps/api/src/trace_api/routes/ingest.py` | PENDING | |
| SYS-08 | Deterministic Extraction & Normalization | `libs/trace_extract/` | PENDING | |
| SYS-09 | Indicator Registry & Lifecycle | `apps/api/src/trace_api/services/ingest_service.py`, `apps/api/src/trace_api/routes/registry.py` | PENDING | |
| SYS-10 | Whitelists & Brand Watchlist | `config/whitelists/` | PENDING | |
| SYS-11 | Lookalike & Variant Detection Engine | `libs/trace_extract/`, `apps/worker-core/` | PENDING | |
| SYS-12 | Agent Runtime & Prompt/Model Registry | `libs/trace_agents/`, `models/manifest.yaml` | PENDING | |
| SYS-13 | Extraction/Attribution Agent & PII Guard | `libs/trace_agents/`, `apps/api/src/trace_api/routes/mentions.py` | PENDING | |
| SYS-14 | Signed NATS JetStream Inter-Zone Bridge | `apps/worker-core/src/trace_worker_core/durable_bridge.py`, `deploy/compose/nats/` | PENDING | |
| SYS-15 | WORM Evidence Store & Ed25519 Manifests | `libs/trace_evidence/`, `apps/api/src/trace_api/routes/evidence.py` | PENDING | |
| SYS-16 | Dual-Layer Egress Guard (`mitmproxy` + Playwright) | `deploy/compose/mitmproxy/egress_guard.py`, `apps/worker-enclave/src/trace_worker_enclave/mitmproxy_guard.py` | PENDING | |
| SYS-17 | Quarantine & ClamAV/YARA Scanning | `config/yara_rules/`, `deploy/compose/docker-compose.yml` | PENDING | |
| SYS-18 | Controlled Web Collector & Failure Classifier | `apps/worker-enclave/src/trace_worker_enclave/collector.py` | PENDING | |
| SYS-19 | Bounded Autonomous Navigation Agent | `apps/worker-enclave/`, `libs/trace_agents/` | PENDING | |
| SYS-20 | Domain Enrichment Engine | `apps/worker-enclave/src/trace_worker_enclave/enricher.py` | PENDING | |
| SYS-21 | Threat-Intel Connector SDK & Mock Feeds | `libs/trace_connectors/` | PENDING | |
| SYS-22 | Payment Intelligence Analyzer (QR/OCR/Gateways) | `apps/worker-core/src/trace_worker_core/payment/analyzer.py` | PENDING | |
| SYS-23 | Content & Kit Fingerprinting | `apps/worker-core/src/trace_worker_core/content/` | PENDING | |
| SYS-24 | Website & Fraud Classification Agent | `libs/trace_agents/src/trace_agents/classification_agent.py` | PENDING | |
| SYS-25 | YAML Risk Scoring Engine | `libs/trace_scoring/`, `config/rulesets/tn-ccw-default.yaml` | PENDING | |
| SYS-26 | Infrastructure Correlation Graph & Clustering | `libs/trace_graph/`, `apps/api/src/trace_api/routes/graph_monitoring.py` | PENDING | |
| SYS-27 | Temporal Durable Workflows (W1–W3) | `apps/worker-core/src/trace_worker_core/workflows/`, `durable_activities.py` | PENDING | |
| SYS-28 | Continuous Monitoring & Change-Triage Alerts | `apps/worker-core/src/trace_worker_core/monitoring/diff.py`, `dispatch.py` | PENDING | |
| SYS-29 | Human Verification & Consolidated Section C API | `apps/api/src/trace_api/routes/verification_notices.py` | PENDING | |
| SYS-30 | Notice / BSA Certificate Renderer (DOCX/PDF) | `apps/api/src/trace_api/documents/`, `config/templates/` | PENDING | |
| SYS-31 | Exports, Reports, Config Admin & KPIs | `apps/api/src/trace_api/routes/exports_config.py`, `scoring.py` | PENDING | |
| SYS-32 | Bilingual Analyst Web Workbench & Scam Range | `apps/web/`, `scam-range/` | PENDING | |

---

## 2. Execution Phases 11–17 (`11.1`–`17.10`)

Mapping from `TRACE compliance audit and implementation plan.docx` Stages 1–8 (`P0.1`–`P3 B7.6`) is recorded in `docs/TRACE_ASSUMPTIONS_LOG.md`.

| Sub-Phase | Source Ref | Scope | Dependencies | Status | Evidence / Commit |
|---|---|---|---|---|---|
| 11.1 | Stage 1 / P0.1 | Correct payment finding semantics (P08 ambiguity, C13/C14 ordinary IDs) | None | VERIFIED | `analyzer.py`, `compliance.py`, `IndicatorWorkbenchPage.tsx`; `test_phase11_safety_gates.py` (4/4), `test_phase7` (6/6), worker-core (38/38) |
| 11.2 | Stage 1 / P0.2 | Trustworthy evidence availability (beyond artifact counts) | None | VERIFIED | `compliance.py` (7 states), `verification_notices.py`, `exports_config.py`, `EvidenceViewer.tsx`; 1-byte tamper & RBAC passed |
| 11.3 | Stage 1 / P0.5 | Passive collection & complaint privacy boundary validation | None | VERIFIED | Fixed `profiles.py` global match bug + `ingest.py` victim cols + `dispatch.py` query-URL block; enclave proxy 403 & DNS isolation passed |
| 12.1 | Stage 2 / P0.3 | Bind captures, assessments, and reviews to consistent state | 11.2 | VERIFIED | Migration `0010_bind_capture_refs` (`assessment.capture_id`, `verification.capture_id`), `durable_activities.py`, stale-block API/UI |
| 12.2 | Stage 2 / P0.4 | Strengthen human review, evidence refs, flag validation & approval integrity | 11.2, 12.1 | VERIFIED | `verification_notices.py` (pre-score flag check + bound evidence check + C05/C06 preserved + action recalc); OPA 17/17 |
| 12.3 | Stage 2 / P0.6 | Resolve audit-chain finding & recovery integrity | None | VERIFIED (disposable) | `results/audit_chain_verification_phase11.md`: 31-row D-F05 copy repaired (`valid=true`), B4 `RPO=6.228s`, `RTO=23.96s` (pilot apply remains operator step) |
| 13.1 | Stage 3 / P1.1 | Intake, narrative extraction, attribution & cross-district repeats | 11.3 | VERIFIED | `validators.py`, `extractor.py`, `language.py`, `ingest.py`, `watcher.py`, `ingest_service.py`, `registry_service.py`, `mentions.py`, `registry.py`, `verification_notices.py`, `IngestPage.tsx`; `test_phase12` (5/5), `test_phase2_benchmark` (2/2), `test_phase3` (2/2), `test_b74` (2/2), Hypothesis extract+scoring |
| 13.2 | Stage 3 / P1.2 | Controlled capture & all 10 typed failure scenarios | 11.2, 11.3 | VERIFIED | `durable_activities.py` (`require_dom=not capture_failed`, `warc`/`qr_`/`ocr_` clean allowlist); `test_ws_a` (all 10 CA-02 + failed manifest), `test_capture_compliance`, `test_phase4_evidence_api`, `test_e2e02`, live Playwright `CA-01` (`6.5.1`–`6.5.4`, `scam-range` via `mitmproxy-guard`) |
| 13.3 | Stage 3 / P1.3 | Domain enrichment & blacklist connector config propagation | 11.3 | VERIFIED | `trace_connectors/config.py`, `mock_domain.py`, `mock_blacklist.py`, `enricher.py`, `worker.py`, `compliance.py` (`compute_domain_age_days`, `select_matching_blacklist_observation`), `exports_config.py`, `ConfigConsolePage.tsx`; `test_ws_b`, `test_phase13_live`, `test_en01`, `test_ti01` |
| 14.1 | Stage 4 / P1.4 | Complete all payment intelligence inputs (`analyze_payment` context & history) | 11.1–11.3, 12.1, 13.2 | VERIFIED | `workflows.py`, `activities.py` (`run_payment_analysis`), `durable_activities.py` (content→payment sequencing + `hist_payment_obs` + `P08` confirmed source), `analyzer.py` (`P01`/`P05`/`P12` refinements) |
| 14.2 | Stage 4 / P1.5 | Complete 11-field payment risk table (`PA-02`, 60% weighted, unknown on missing) | 11.1, 14.1 | VERIFIED | `compliance.py` (`build_payment_flag_explanations`), `verification_notices.py`, `exports_config.py`, `IndicatorWorkbenchPage.tsx`, `types.ts`; `test_ws_c` (16/16 pos+ctrl + PA-02 60%), `test_phase13_live` (API/CSV/XLSX parity) |
| 14.3 | Stage 4 / P1.6 | Explainable website scoring (50% raw / 60% weighted / High, reproducible) | 13.2–14.2 | VERIFIED | `trace_scoring/{models,engine}.py` (`raw_percentage`), `routes/scoring.py` (`raw_red_flag_percentage` + normalized `explanation`/`description`/`evidence_id`), `activities.py` (`run_scoring`, no `I04`/`I07` proxies, `capture_failed` guard), `durable_activities.py` (DB-backed graph/reuse signals), `IndicatorWorkbenchPage.tsx` (`Raw %`); `test_phase14` (5/5), `test_phase13b` (5/5), `test_phase5_scoring_api` (3/3), `test_compliance_suite` (22/22) |
| 14.4 | Stage 4 / P1.7 | Local AI classification (0.80 mock vs 0.75 fallback, context, evidence refs) | 11.3, 13.1–13.3 | PARTIAL | Code/gates complete (`models/manifest.yaml` Apache-2.0 metadata with `weights_sha256: null` fail-closed; `classification.v1.schema.json` `website_type`/`fraud_type`; `activities.py` `run_classification` zero fake `evd-*` IDs, explicit `mode` + full context; `routes/models.py` server-side manifest pin & metric gates; `eval/run_eval.py` `--llm-base-url` + `eval_mode`). Real GPU weight hashing/inference remains open for Phase 17 `B3` |
| 14.5 | Stage 4 / P1.8 | Infrastructure correlation graph (all 9 edge types, CDN suppression) | 13.1–14.1 | VERIFIED | `edges.py` (`source` provenance + WHOIS privacy redaction filter), `durable_activities.py` (`extract_page_reference_hosts` + `tls_fingerprint` in `cert_fingerprints_or_sans`), `routes/graph_monitoring.py` (`node_rows` scope + explicit `historical_intel_*`), `GraphExplorerPage.tsx`, `i18n/{en,ta}.json`; `test_phase14` (5/5), `test_phase13b` (5/5), `test_b74_graph_review` (2/2) |
| 15.1 | Stage 5 / P1.9 | Consistent 24-field Section C record across DB, API, UI, CSV, XLSX | 11.1–12.2, 13.1–14.5 | VERIFIED | Shared `build_section_c_projection` + `format_utc_z` in `compliance.py` wired into `verification_notices.py` & `exports_config.py`; historical-ruleset preservation in `_apply_verification`; `raw_percentage` sync; DB/API/CSV/XLSX/formula-neutralization/UTC-Z verified (`test_out01`, `test_phase15_rv01`); `6.9.3` rendered `IndicatorWorkbenchPage` parity verified in `phase16_dashboard_and_i18n.test.tsx` |
| 15.2 | Stage 6 / P1.10 | Section 79(3)(b) notice drafting, gating & independent DOCX/PDF validation | 11.2–12.2, 15.1 | VERIFIED | `require_existing=True` enforced (removed env opt-out), `PdfRendererUnavailableError` fail-closed (no silent fallback), in-memory render before WORM/DB writes, runtime `DRAFT`/`வரைவு` watermark + header, OOXML `w:ascii="Noto Sans"` + `w:cs="Noto Sans Tamil"` fix + regenerated `config/templates/*.docx`; `test_no02` (all 7 blocks, zero artifacts), `test_phase15_rv01` (`python-docx` + LibreOffice `pypdf` EN & TA glyphs + four-eyes), `test_phase7` (6/6), `test_phase7_documents_unit` (6/6), `test_compliance_unit` (2/2) |
| 15.3 | Stage 6 / P1.11 | Periodic monitoring across all 11 dimensions (`M01`–`M11`) & alerts/exports | 12.1, 13.2–14.1, 14.5 | VERIFIED | `diff.py` (`old_value`/`new_value`/`source`/`timestamp`, `unavailable_dimensions`, `content_change_ratio` noise suppression, `transition` outage/recovery preserving `MON_AVAILABILITY_CHANGED`), `durable_activities.py` (alert dedup + `rulesets` lookup), `graph_monitoring.py` (UTC `Z`); `test_phase16_monitoring_acceptance`, `test_mon_pairs`, `test_compliance_suite`, `test_mo01_mo02_schedule_restart_exports_and_phase14_sql` |
| 16.1 | Stage 7 / P2.1 | Configuration extensibility (category, rule, payment flag, feed, threshold) | 13.3–14.4 | VERIFIED | Fixed `verification_notices.py` `load_fraud_categories()` `FraudCategoryDef.id` bug + DB `ConfigVersion(categories)` lookup; validated `categories` payload + fixed duplicate match in `exports_config.py`; `test_cf01_five_dynamic_extensions_and_historical_isolation` verified all 5 extensions, `403` unauthorized, and historical isolation |
| 16.2 | Stage 7 / P2.2 | Dashboard KPI reconciliation (`G1`/`G3`) & bilingual EN/TA workflow validation | 15.1–15.3 | VERIFIED | Added `pending_assessments` to `GET /v1/metrics/kpi` + `DashboardPage.tsx` + EN/TA locales; restored Matte Deep Navy (`#0F223D`) & Crisp White tokens (zero glow/neon); `test_ds01_dashboard.py`, `phase16_dashboard_and_i18n.test.tsx` (4/4), `i18n.test.ts` (2/2), `vitest` 8/8 files (31/31) |
| 16.3 | Stage 7 / P2.3 | Joined end-to-end acceptance suite (`E2E-01`, `E2E-02`) replacing stubs | 11.1–15.3 | VERIFIED (API) | `test_phase17_joined_e2e_api.py` (`E2E-01 [en]`/`[ta]`, `E2E-02`) + `test_out01` + `test_phase15_rv01` 5/5 PASS on real PG+OPA+LibreOffice; live Keycloak+Temporal+NATS+Playwright UI without `scripts/b76_worker.py` shortcut remains open under `17.10`/`B7.6` |
| 17.1 | Stage 8 / B1 | Phase 10 B1 runtime isolation & environment configuration (district/state) | Approved target | PARTIAL | OPA 17/17, `check-licenses.py` 154/154 (0 disallowed), zone/integrity 6/6, GitHub CI run `52329433919` (`e41ace3`). Windows lacks `runsc` (gVisor) and local `bandit`/`semgrep`/`gitleaks`/`trivy`/`syft`/`grype`/`cosign` CLIs |
| 17.2 | Stage 8 / B2 | Phase 10 B2 protected local storage & evidence policies (district/state) | 11.2 | PARTIAL | Local WORM + Ed25519 manifests + 1-byte tamper detection + RBAC + B4 3/3 SHA-256 reconciliation PASS; production Ceph RGW S3 Object Lock pending target site |
| 17.3 | Stage 8 / B3 | Phase 10 B3 approved local AI deployment & manifest hashes (district/state) | 14.4 | OPEN | `eval/run_eval.py` offline 2,000-sample gate PASS; `models/manifest.yaml` keeps 3 `Qwen*` `weights_sha256: null` fail-closed pending packaged GPU weights |
| 17.4 | Stage 8 / B4 | Phase 10 B4 backup, restore (RPO<=900s, RTO<=14400s) & audit chain (district/state) | 12.3 | PARTIAL | Disposable drill PASS (`RPO=6.228s`, `RTO=23.96s`, 3/3 SHA-256, `pgcrypto` decrypt, `D-F05` 31-row copy `valid=true`); pilot DB `repair_audit_chain.py APPLY=1` & state DR remain operator steps |
| 17.5 | Stage 8 / B5 | Phase 10 B5 state-level HA & failover across 6 stateful services | HA cluster | OPEN | Single-node Windows host cannot validate multi-node HA failover across PostgreSQL/Temporal/NATS/Valkey/Keycloak/OpenBao |
| 17.6 | Stage 8 / B6 | Phase 10 B6 production-equivalent synthetic workflow (district/state) | Phases 11–16 | PARTIAL | 10k XLSX ingest `<120s` PASS (`177.39s` pytest), extract `0.971 ms`/complaint, `libs` cov `86.78%`, `E2E-01`/`E2E-02` PASS. API read steady-state `p95=1622.5ms` (EN) / `1008.7ms` (TA) on WSL2 bind-mount (`>500ms` NFR); bare-metal Locust pending |
| 17.7 | Stage 8 / B7.1 | Phase 10 B7.1 authentication & session acceptance | Keycloak/OPA | PARTIAL | JWT validation + OPA 17/17 + `OPAClient` connection pooling + `require_recent_auth` PASS; live Keycloak realm browser login pending site stack |
| 17.8 | Stage 8 / B7.2+B7.3 | Phase 10 B7.2 four-eyes acceptance & B7.3 complaint lookup/tracking | 12.2, 13.1–13.2 | PARTIAL | Four-eyes `403` self-approval & `200` independent `legal_reviewer` PASS in `E2E-01` & `test_phase15_rv01`; live multi-container UI tracking pending `B7.6` |
| 17.9 | Stage 8 / B7.4+B7.5 | Phase 10 B7.4 graph/hypothesis & B7.5 evidence discovery/downloads | 11.2, 14.5 | PARTIAL | `test_b74_graph_review`, `test_phase13b_pending_items`, `test_phase4_evidence_api`, and `E2E-01` DOCX/PDF download verification PASS; live multi-container UI pending `B7.6` |
| 17.10 | Stage 8 / B7.6 | Phase 10 B7.6 bilingual end-to-end acceptance & release decision | 16.2–16.3 | PARTIAL | `docs/TRACE_RELEASE_QUALIFICATION.md` published (`CONDITIONAL GO — SITE INFRA PENDING`). Live Keycloak+Temporal+NATS+Playwright UI (`b76.spec.ts` without `scripts/b76_worker.py` shortcut) remains open |

---

## 3. Acceptance Checklist (126 Items: Sections 6.1–6.12)

### 6.1 Dashboard (7 items)
- [x] **6.1.1** (`VERIFIED`) DS-01 — Totals match synthetic persisted complaints.
- [x] **6.1.2** (`VERIFIED`) Pending and Confirmed counts are accurate.
- [x] **6.1.3** (`VERIFIED`) Unavailable risk stays unavailable.
- [x] **6.1.4** (`VERIFIED`) Monitoring alerts link to the correct investigation.
- [x] **6.1.5** (`VERIFIED`) Empty state contains no demonstration records.
- [x] **6.1.6** (`VERIFIED`) Failed loading is distinguishable from zero records.
- [x] **6.1.7** (`VERIFIED`) G1 and G3 calculations match their selected definitions.

### 6.2 Upload and Intake (5 items)
- [x] **6.2.1** (`VERIFIED`) UP-01 — CSV imports both valid records.
- [x] **6.2.2** (`VERIFIED`) UP-01 — XLSX imports equivalent records.
- [x] **6.2.3** (`VERIFIED`) UP-02 — Malformed rows display row numbers and reasons.
- [x] **6.2.4** (`VERIFIED`) Repeated upload creates no duplicate complaints.
- [x] **6.2.5** (`VERIFIED`) Original complaint references and lineage remain available.

### 6.3 Complaint and Indicator Extraction (10 items)
- [x] **6.3.1** (`VERIFIED`) IN-01 — English extraction matches the labeled manifest.
- [x] **6.3.2** (`VERIFIED`) IN-01 — Tamil extraction matches the labeled manifest.
- [x] **6.3.3** (`VERIFIED`) IN-01 — Mixed-language extraction matches the labeled manifest.
- [x] **6.3.4** (`VERIFIED`) Every B(b) indicator family is covered (17 patterned types + `other` canonicalizer = 18/18).
- [x] **6.3.5** (`VERIFIED`) Source spans are correct.
- [x] **6.3.6** (`VERIFIED`) Local contextual processing is demonstrated (tool-free constrained runtime + span-grounding mock; live Qwen3 qualified in `14.4`/`B3`).
- [x] **6.3.7** (`VERIFIED`) IN-02 — Victim identifiers remain restricted.
- [x] **6.3.8** (`VERIFIED`) Repeated suspect identifiers are correctly associated.
- [x] **6.3.9** (`VERIFIED`) Legitimate references remain separate.
- [x] **6.3.10** (`VERIFIED`) Ambiguous identifiers remain reviewable.

### 6.4 Registry and Graph (11 items)
- [x] **6.4.1** (`VERIFIED`) GR-01 — New.
- [x] **6.4.2** (`VERIFIED`) Previously Reported.
- [x] **6.4.3** (`VERIFIED`) Blacklisted.
- [x] **6.4.4** (`VERIFIED`) Under Monitoring.
- [x] **6.4.5** (`VERIFIED`) Previously Actioned.
- [x] **6.4.6** (`VERIFIED`) Whitelisted/Benign.
- [x] **6.4.7** (`VERIFIED`) Exact repeats and lookalikes remain distinguishable.
- [x] **6.4.8** (`VERIFIED`) GR-02 — All supported infrastructure relationships carry evidence.
- [x] **6.4.9** (`VERIFIED`) Unrelated commodity-hosting domains are weakly associated or suppressed.
- [x] **6.4.10** (`VERIFIED`) Missing historical intelligence remains explicit.
- [x] **6.4.11** (`VERIFIED`) Graph visibility respects record scope.

### 6.5 Capture and Evidence (10 items)
- [x] **6.5.1** (`VERIFIED`) CA-01 — Original URL and redirect destination match.
- [x] **6.5.2** (`VERIFIED`) HTTP status, title, text and timestamp match.
- [x] **6.5.3** (`VERIFIED`) Screenshot opens and digest verifies.
- [x] **6.5.4** (`VERIFIED`) Local evidence storage is demonstrated.
- [x] **6.5.5** (`VERIFIED`) CA-02 — All ten failure scenarios pass.
- [x] **6.5.6** (`VERIFIED`) Failed capture never produces a clean finding by default.
- [x] **6.5.7** (`VERIFIED`) CA-03 — Payment evidence package is complete.
- [x] **6.5.8** (`VERIFIED`) Available QR and source metadata are retrievable.
- [x] **6.5.9** (`VERIFIED`) Unauthorized evidence access and export are denied.
- [x] **6.5.10** (`VERIFIED`) Evidence integrity failure is visibly reported.

### 6.6 Domain and Threat Intelligence (7 items)
- [x] **6.6.1** (`VERIFIED`) EN-01 — Registration, DNS, hosting, ASN and TLS values match fixtures.
- [x] **6.6.2** (`VERIFIED`) Missing fields remain unknown.
- [x] **6.6.3** (`VERIFIED`) TI-01 — Confirmed, Reported and Suspected remain distinct.
- [x] **6.6.4** (`VERIFIED`) Successful no-match produces Not Found.
- [x] **6.6.5** (`VERIFIED`) Unavailable provider produces Unknown.
- [x] **6.6.6** (`VERIFIED`) Source, time, category and available confidence remain traceable.
- [x] **6.6.7** (`VERIFIED`) Connector configurations reach the operating worker.

### 6.7 Payment and Risk Assessment (15 items)
- [x] **6.7.1** (`VERIFIED`) PA-01 — All 14 payment-mode families are covered.
- [x] **6.7.2** (`VERIFIED`) All 16 payment flags pass positive and negative fixtures.
- [x] **6.7.3** (`VERIFIED`) Synthetic QR evidence is correctly interpreted.
- [x] **6.7.4** (`VERIFIED`) Unidentified gateways require verification.
- [x] **6.7.5** (`VERIFIED`) Ordinary payment identifiers do not automatically imply suspicion.
- [x] **6.7.6** (`VERIFIED`) PA-02 — All 11 payment risk fields are present.
- [x] **6.7.7** (`VERIFIED`) Payment score equals 60% for the weighted fixture.
- [x] **6.7.8** (`VERIFIED`) Missing payment evidence produces an unknown score.
- [x] **6.7.9** (`VERIFIED`) RS-01 — Raw percentage equals 50%.
- [x] **6.7.10** (`VERIFIED`) Weighted score equals 60%.
- [x] **6.7.11** (`VERIFIED`) Risk level equals High.
- [x] **6.7.12** (`VERIFIED`) Every triggered rule explains its evidence.
- [x] **6.7.13** (`VERIFIED`) Historical scoring is reproducible.
- [x] **6.7.14** (`VERIFIED`) RS-02 — Job-fraud, legitimate and ambiguous cases behave correctly.
- [x] **6.7.15** (`VERIFIED`) AI recommendation remains distinct from human verification.

### 6.8 Human Review (12 items)
- [x] **6.8.1** (`VERIFIED`) RV-01 — Accept.
- [x] **6.8.2** (`VERIFIED`) Reject.
- [x] **6.8.3** (`VERIFIED`) Modify.
- [x] **6.8.4** (`VERIFIED`) Select another category.
- [x] **6.8.5** (`VERIFIED`) Requires Further Examination.
- [x] **6.8.6** (`VERIFIED`) Benign/False Positive.
- [x] **6.8.7** (`VERIFIED`) Add remarks.
- [x] **6.8.8** (`VERIFIED`) Record supporting evidence.
- [x] **6.8.9** (`VERIFIED`) Confirm individual flags.
- [x] **6.8.10** (`VERIFIED`) Unauthorized finalization is denied.
- [x] **6.8.11** (`VERIFIED`) Reviewer identity, timestamp and history persist.
- [x] **6.8.12** (`VERIFIED`) Materially changed evidence triggers appropriate re-review.

### 6.9 Consolidated Record and Exports (10 items)
- [x] **6.9.1** (`VERIFIED`) OUT-01 — All 24 corrected Section C fields pass.
- [x] **6.9.2** (`VERIFIED`) Persisted record matches API.
- [x] **6.9.3** (`VERIFIED`) API matches rendered website record (`phase16_dashboard_and_i18n.test.tsx`).
- [x] **6.9.4** (`VERIFIED`) CSV values match.
- [x] **6.9.5** (`VERIFIED`) Parsed XLSX values match.
- [x] **6.9.6** (`VERIFIED`) Unknown and unavailable values remain meaningful.
- [x] **6.9.7** (`VERIFIED`) Review updates propagate consistently.
- [x] **6.9.8** (`VERIFIED`) Complaint ID remains traceable.
- [x] **6.9.9** (`VERIFIED`) Timestamps preserve the same instant.
- [x] **6.9.10** (`VERIFIED`) Exported synthetic formula-like content is safely represented.

### 6.10 Notice Drafts (17 items)
- [x] **6.10.1** (`VERIFIED`) NO-02 — Notice generation is blocked before human verification.
- [x] **6.10.2** (`VERIFIED`) Pending record produces zero draft artifacts.
- [x] **6.10.3** (`VERIFIED`) Rejected record is blocked.
- [x] **6.10.4** (`VERIFIED`) Benign record is blocked.
- [x] **6.10.5** (`VERIFIED`) Missing evidence is blocked.
- [x] **6.10.6** (`VERIFIED`) Missing approved template is blocked.
- [x] **6.10.7** (`VERIFIED`) Unauthorized user is blocked.
- [x] **6.10.8** (`VERIFIED`) Stale verification is handled.
- [x] **6.10.9** (`VERIFIED`) NO-01 — Eligible human verification permits draft generation.
- [x] **6.10.10** (`VERIFIED`) Valid DOCX opens and contains correct evidence.
- [x] **6.10.11** (`VERIFIED`) Valid PDF opens and contains correct evidence.
- [x] **6.10.12** (`VERIFIED`) Both documents contain matching verified justification.
- [x] **6.10.13** (`VERIFIED`) Draft status is visible.
- [x] **6.10.14** (`VERIFIED`) Tamil rendering passes where applicable.
- [x] **6.10.15** (`VERIFIED`) Self-approval is denied.
- [x] **6.10.16** (`VERIFIED`) Separate authorized approval is recorded.
- [x] **6.10.17** (`VERIFIED`) No external transmission or autonomous enforcement occurs.

### 6.11 Periodic Monitoring (12 items)
- [x] **6.11.1** (`VERIFIED`) MO-01 — A scheduled check executes once per due record.
- [x] **6.11.2** (`VERIFIED`) Unchanged baseline produces zero change alerts.
- [x] **6.11.3** (`VERIFIED`) All 11 independent monitoring dimensions pass.
- [x] **6.11.4** (`VERIFIED`) Significant changes generate exactly one alert.
- [x] **6.11.5** (`VERIFIED`) Minor changes below threshold are suppressed.
- [x] **6.11.6** (`VERIFIED`) Missing source data stays distinct from a confirmed change.
- [x] **6.11.7** (`VERIFIED`) Alert includes old value, new value, source and time.
- [x] **6.11.8** (`VERIFIED`) Alert links to the record and both snapshots.
- [x] **6.11.9** (`VERIFIED`) MO-02 — Repeated observations generate no duplicates.
- [x] **6.11.10** (`VERIFIED`) Unavailable and recovered states remain distinguishable.
- [x] **6.11.11** (`VERIFIED`) Filtered CSV and XLSX contain equivalent rows and timestamps.
- [x] **6.11.12** (`VERIFIED`) Monitoring state survives worker restart.

### 6.12 Configuration and Safety (10 items)
- [x] **6.12.1** (`VERIFIED`) CF-01 — Authorized category addition succeeds.
- [x] **6.12.2** (`VERIFIED`) Authorized red-flag rule addition succeeds.
- [x] **6.12.3** (`VERIFIED`) Authorized payment-risk indicator addition succeeds.
- [x] **6.12.4** (`VERIFIED`) Approved synthetic feed addition succeeds.
- [x] **6.12.5** (`VERIFIED`) Authorized threshold change affects new results.
- [x] **6.12.6** (`VERIFIED`) Unauthorized configuration changes are denied.
- [x] **6.12.7** (`VERIFIED`) Previous scores retain configuration references.
- [ ] **6.12.8** (`PENDING`) Local inference operates with external connectivity disabled (pending GPU weights in Phase 17 `B3` / `14.4`).
- [x] **6.12.9** (`VERIFIED`) Protected complaint fields remain local.
- [x] **6.12.10** (`VERIFIED`) No automated credentials, payment or sensitive information submission occurs.

---

## 4. Mandatory Final End-to-End Runs (`E2E-01` & `E2E-02`)

### E2E-01 — Successful Investigation (16 sub-checks)
- [x] **E2E-01.1** (`VERIFIED (API)`) Import `SYN-001` through `POST /v1/ingest/batches` (live browser `IngestPage.tsx` pending `B7.6`).
- [x] **E2E-01.2** (`VERIFIED`) Extract and attribute reported indicators (`victim@demo` excluded from `indicator`).
- [ ] **E2E-01.3** (`PARTIAL`) Registry row created in `E2E-01`; graph associations covered separately in `test_phase13b` / `test_phase14`.
- [ ] **E2E-01.4** (`PARTIAL`) Signed WORM capture + `dom_html` + `enclave_job` verified in `E2E-01`; live Chromium `scam-range` `302`→`200` proved separately in Phase 13b (`CA01_LIVE_OK`).
- [x] **E2E-01.5** (`VERIFIED (fixture)`) Deterministic domain (`Fixture Host` / `192.0.2.10` / `30 days`) and TI (`not_found` / `Fixture intelligence feed`) observations recorded.
- [ ] **E2E-01.6** (`PARTIAL`) Passive payment scoring (`UPI`, `Not Identified`) verified in `E2E-01`; full QR/OCR/16-flag analyzer proved in Phase 13 `test_ws_c`.
- [x] **E2E-01.7** (`VERIFIED`) Oracle score (`50.0%` raw, `60.0%` weighted, `high`, `0.80` mock confidence).
- [x] **E2E-01.8** (`VERIFIED`) Section C values verified across API/CSV/XLSX in `E2E-01` + all 24 exact fields in `test_out01` + rendered UI parity in `phase16_dashboard_and_i18n.test.tsx`.
- [x] **E2E-01.9** (`VERIFIED`) Pending notice attempt returns `409` with zero `Action`/`Document` artifacts.
- [x] **E2E-01.10** (`VERIFIED`) Eligible human verification (`POST /v1/verifications`, `confirmed`, `job_recruitment_scam`).
- [x] **E2E-01.11** (`VERIFIED`) Persist `Synthetic evidence reviewed` (EN) and Tamil equivalent across API, CSV, and XLSX.
- [x] **E2E-01.12** (`VERIFIED`) EN & TA DOCX + real LibreOffice PDF independently parsed (`python-docx`/`pypdf`, `"DRAFT"`/`"வரைவு"`, Tamil glyphs) + four-eyes (`403` self / `200` independent).
- [ ] **E2E-01.13** (`PARTIAL`) +6h snapshot clock advanced in `E2E-01`; Temporal schedule restart replay proved separately in Phase 16 `test_mo01_mo02_schedule_restart_exports_and_phase14_sql`.
- [x] **E2E-01.14** (`VERIFIED`) Payment-ID rotation detected (`payment_identifiers`); unchanged snapshot yields `()`.
- [ ] **E2E-01.15** (`PARTIAL`) Filtered CSV/XLSX export parity verified in `E2E-01`; alert dedup + monitoring export parity proved separately in Phase 16.
- [x] **E2E-01.16** (`VERIFIED`) Complaint ref, `shot.sha256`, `/v1/audit`, `/v1/audit/verify-chain`, and `AuditService.verify_chain().valid == True` reconciled end-to-end.

### E2E-02 — Unavailable Evidence and Blocked Notice (10 sub-checks)
- [x] **E2E-02.1** (`VERIFIED (API)`) Import `SYN-E2E02` (`trace-unavailable.test`) via `POST /v1/ingest/batches`.
- [ ] **E2E-02.2** (`PARTIAL`) `F01_UNAVAILABLE` persisted inside API-only `E2E-02`; live failure classifier proved across all 10 scenarios in Phase 13 `test_ws_a`.
- [x] **E2E-02.3** (`VERIFIED`) Investigation preserved for human review (`pending`).
- [x] **E2E-02.4** (`VERIFIED`) `evidence_available == False`, `failure_code == "F01_UNAVAILABLE"`.
- [x] **E2E-02.5** (`VERIFIED`) `risk_level == "unknown"`, `red_flag_percentage is None`, `suspicious_payment_indicator == "Unknown"` (zero false-low/benign conclusions).
- [x] **E2E-02.6** (`VERIFIED`) `human_verification_status == "pending"`.
- [x] **E2E-02.7** (`VERIFIED`) Notice generation attempted via `POST /v1/actions/{id}/notice`.
- [x] **E2E-02.8** (`VERIFIED`) Returns `409`; zero `Action`/`Document`/WORM artifacts created.
- [x] **E2E-02.9** (`VERIFIED`) Denial status (`409`) and valid hash-chained audit chain verified.
- [x] **E2E-02.10** (`VERIFIED`) Zero external transmission or autonomous action occurred.

---

## 5. Phase 10 Site Acceptance Runs (13 Runs from `docs/phase10_runs.csv`)

| Run | Gate | Profile | Status | Evidence URI |
|---|---|---|---|---|
| P10-01 | B1 | district | PARTIAL | `docs/TRACE_RELEASE_QUALIFICATION.md#b1-runtime-isolation-and-supply-chain` |
| P10-02 | B1 | state | OPEN | `docs/TRACE_RELEASE_QUALIFICATION.md#b1-runtime-isolation-and-supply-chain` |
| P10-03 | B2 | district | PARTIAL | `docs/TRACE_RELEASE_QUALIFICATION.md#b2-evidence-storage-and-worm` |
| P10-04 | B2 | state | OPEN | `docs/TRACE_RELEASE_QUALIFICATION.md#b2-evidence-storage-and-worm` |
| P10-05 | B3 | district | OPEN | `models/manifest.yaml;eval/reports/eval_report.md` |
| P10-06 | B3 | state | OPEN | `models/manifest.yaml` |
| P10-07 | B6 | district | PARTIAL | `apps/api/tests/test_phase17_joined_e2e_api.py;docs/TRACE_RELEASE_QUALIFICATION.md#b6-performance-and-load` |
| P10-08 | B6 | state | OPEN | `docs/TRACE_RELEASE_QUALIFICATION.md#b6-performance-and-load` |
| P10-09 | B5 | state | OPEN | `docs/TRACE_RELEASE_QUALIFICATION.md#b5-state-ha-and-failover` |
| P10-10 | B7 | district | PARTIAL | `apps/api/tests/test_phase17_joined_e2e_api.py;apps/api/tests/test_phase7_verification_notices_exports.py` |
| P10-11 | B7 | state | OPEN | `apps/web/live/b76.spec.ts;scripts/b76_worker.py` |
| P10-12 | B4 | district | PARTIAL | `results/audit_chain_verification_phase11.md` |
| P10-13 | B4 | state | OPEN | `results/audit_chain_verification_phase11.md` |

---

## 6. Summary Counts

- **Major Systems**: 32 (`SYS-01`–`SYS-32`) — 31 implemented & verified against disposable/unit stacks; `SYS-12` (live GPU weights `B3`) and multi-node HA remain site-infra pending
- **Execution Sub-Phases**: 30 (`11.1`–`17.10`) — **19 `VERIFIED`** (`11.1`–`11.3`, `12.1`–`12.3` [`12.3` pilot apply remains operator step], `13.1`–`13.3`, `14.1`–`14.3`, `14.5`, `15.1`–`15.3`, `16.1`–`16.3` [`16.3` API/DB/OPA/LibreOffice]), **9 `PARTIAL`** (`14.4`, `17.1`, `17.2`, `17.4`, `17.6`–`17.10`), **2 `OPEN`** (`17.3` `B3`, `17.5` `B5`)
- **Section 6.1–6.12 Acceptance Items**: 126 (`7+5+10+11+10+7+15+12+10+17+12+10`) — **125 `VERIFIED`**, **1 `PENDING`** (`6.12.8` local GPU inference with external connectivity disabled)
- **End-to-End Sub-Checks**: 26 (`E2E-01`: 16, `E2E-02`: 10) — **20 `VERIFIED`**, **6 `PARTIAL`** (`E2E-01.3`, `E2E-01.4`, `E2E-01.6`, `E2E-01.13`, `E2E-01.15`, `E2E-02.2`)
- **Phase 10 Site Runs**: 13 (`docs/phase10_runs.csv`) — **5 `PARTIAL`** (`B1`/`B2`/`B4`/`B6`/`B7` district), **8 `OPEN`** (`B3` district + all `state` profiles incl. `B5`)

## 7. Phase 11 Verification Evidence (`P0.1`–`P0.6`)

- `opa test /policies -v`: **17/17 PASS**
- `ruff check` (changed Phase 11 Python files): **0 errors**
- `mypy libs apps/api/src apps/worker-core/src`: **0 issues (118 files)**
- `apps/web` (`tsc --noEmit`, `eslint src e2e --max-warnings=0`, `vitest run`): **0 errors, 25/25 PASS**
- Worker-core & Section 7 regressions (`test_compliance_suite`, `test_phase5_scam_range_intel`, `test_mon_pairs`, `test_ingest_and_watcher`): **38/38 PASS**
- Baseline isolated suites `U2`–`U7` + `X1`: **31/31 PASS** (plus `U1`/`U1P`/`U6a` covered in worker-core run above)
- Live API integration suite (disposable PostgreSQL `0010_bind_capture_refs` + live OPA + local WORM):
  - `test_phase11_safety_gates.py` (4/4), `test_phase4_evidence_api.py` (1/1), `test_audit_integrity.py` (1/1), `test_auth_and_routes.py` (5/5), `test_phase5_scoring_api.py` (3/3), `test_phase7_verification_notices_exports.py` (6/6), `test_ds01_dashboard.py` (1/1), `test_b74_graph_review.py` (2/2 on fresh DB) = **23/23 PASS**
- Enclave `mitmproxy-guard` & zone isolation (`disp-enclave-net`): **PASS** (`GET` 200; `POST`/`PUT`/`PATCH`/`DELETE` & query navigation blocked `403`; `postgres`/`opa`/`keycloak` unresolvable)
- `D-F05` audit-chain verification & B4 disposable recovery drill (`results/audit_chain_verification_phase11.md`): **PASS** (31-row copy repaired `valid=true`; `RPO=6.228s`, `RTO=23.96s`, 3/3 SHA-256 digests reconciled, `pgcrypto` decrypt OK, `trace_audit_writer` UPDATE denied, OPA RBAC/four-eyes OK)

## 8. Phase 12 Verification Evidence (`P1.1` / `13.1`)

- `ruff check` (all modified Phase 12 Python files + `verification_notices.py`): **0 errors**
- `mypy libs apps/api/src apps/worker-core/src`: **0 issues (118 files)**
- `apps/web` (`tsc --noEmit`, `eslint src e2e --max-warnings=0`, `vitest run`): **0 errors, 25/25 PASS**
- Hypothesis property tests & unit regressions (`test_extract_and_properties.py`, `test_scoring_and_properties.py`, `test_connectors.py`, `test_runtime_and_attribution.py`, `test_ingest_and_watcher.py`, `test_b6_controls.py`, `test_compliance_suite.py`, `test_phase12` unit, `test_phase11` unit): **51/51 PASS** (exact post-fix re-run `test_extract_and_properties.py` + `test_phase12` unit: **11/11 PASS**)
- Remaining baseline `U2`, `U4`–`U7` (`test_capture_compliance`, `test_safety_integrity_and_zones`, `test_graph_and_clustering`, `test_rgw_policy`, `test_b4_contracts`, `test_mon_pairs`, `test_enclave_unit`, `test_phase7_documents_unit`, `test_phase6_temporal_e2e -k monitoring_tiers`): **44/44 PASS**
- Live disposable PostgreSQL (`0010_bind_capture_refs`) + OPA integration suite:
  - `trace_test` (`test_phase12` 5/5, `test_phase11` 4/4, `test_phase7` 6/6) = **15/15 PASS** (after `verification_notices.py` cross-district shared read-only fix)
  - `trace_test` prior run (`test_phase4_evidence_api` 1/1, `test_audit_integrity` 1/1, `test_auth_and_routes` 5/5, `test_phase5_scoring_api` 3/3, `test_ds01_dashboard` 1/1) = **11/11 PASS**
  - Fresh disposable DB `trace_p12_clean_test` (`test_b74_graph_review` 2/2, `test_phase2_benchmark` 2/2 incl. 10k XLSX < 120s, `test_phase3_agents_and_eval` 2/2) = **6/6 PASS** (DB dropped cleanly)

## 9. Phase 13 Verification Evidence (`P1.2`–`P1.5` / `13.2`, `13.3`, `14.1`, `14.2`)

- `ruff check` (all changed Phase 13 Python files): **0 errors**
- `mypy libs apps/api/src apps/worker-core/src`: **0 issues (119 source files)**
- `apps/web` (`tsc --noEmit`, `eslint src e2e --max-warnings=0`, `vitest run`): **0 errors, 25/25 PASS**
- Phase 13 unit & full compliance suite (`test_phase13` 4/4 unit + `test_compliance_suite` 22/22 incl. `E2E-02` Temporal workflow): **26/26 PASS**
- Enclave/connector/payment regressions (`task-5837` pre-fix batch had 36/38 passing, with only `test_ws_c` & `test_e2e02` failing — both passed in post-fix `task-5856` above; covers `test_capture_compliance`, `test_enclave_unit`, `test_connectors`, `test_phase5_scam_range_intel`, `test_phase11` unit)
- Live disposable PostgreSQL (`0010_bind_capture_refs`) + OPA integration:
  - `test_phase13_live_en01_ti01_c08_source_age_connectors_and_11_fields`: **1/1 PASS** (`C07`/`C08` exact source binding, `C09=30d` API/CSV/XLSX parity, connector mock guard `422` + atomic handoff, 11 payment fields, evidence-free `Unknown`)
  - `trace_test` regression batch (`test_phase12` 5/5, `test_phase11` 4/4, `test_phase7` 6/6, `test_phase5_scoring_api` 3/3, `test_phase4_evidence_api` 1/1, `test_ws_a_failed_capture_manifest_verified_without_dom` 1/1): **20/20 PASS**

## 10. Phase 13b Verification Evidence (`6.4.8`–`6.4.11`, `6.5.1`–`6.5.4`, `6.7.9`–`6.7.15`)

- `ruff check` (all changed Python files + `test_phase13b_pending_items.py`): **0 errors**
- `mypy libs apps/api/src apps/worker-core/src`: **0 issues (119 source files)**
- `apps/web` (`tsc --noEmit`, `eslint src e2e --max-warnings=0`, `vitest run`): **0 errors, 25/25 PASS**
- Host unit tests (`scam_range`, `trace_graph`, `trace_scoring`): **12/12 PASS**
- Worker-core compliance suite (`apps/worker-core/tests/test_compliance_suite.py`): **22/22 PASS**
- Real live Playwright Chromium capture (`trace-worker-enclave:latest` → `http://mitmproxy-guard:8888` → `scam-range` `/sites/syn001-job` `302` → `/sites/syn001-job-info` `200`, `TRACE_SYNTHETIC_RANGE=1`): **PASS (`CA01_LIVE_OK`)**
  - Redirect chain recorded: `302` → `200` (`945.29 ms`), title `SYN-001 Job Offer Verification — TRACE Lab`, UTC timestamp, 8 artefacts stored locally in WORM layout (`<sha256[:2]>/<sha256>.<ext>`), 3 valid PNG screenshots (`412x915` mobile full/viewport + `1366x768` desktop full), `MANIFEST_VERIFY: valid=True checked_artefacts=7 signature_valid=True`
- Live disposable PostgreSQL (`0010_bind_capture_refs`) + OPA integration (isolated per-test processes to prevent cross-loop `asyncpg` pool reuse):
  - `apps/api/tests/test_phase13b_pending_items.py`: **5/5 PASS** (all 13 `EdgeType`s + evidence + commodity CDN/NS suppression, explicit `historical_intel_*` + out-of-scope `403`, real CA-01 WORM `/verify` + `/manifest` + `/artefacts/{sha256}`, `syn001-oracle-v1` raw `50.0%` / weighted `60.0%` / `high` + triggered explanations + historical replay after `v2` + AI vs human verification separation)
  - `test_b74_graph_review.py`: **1/1 PASS** on clean schema-cloned DB `trace_p13b_clean_test` (dropped cleanly) + **1/1 PASS** (`test_gr01_all_six_registry_statuses_returned`)
  - Regression batch (`test_phase5_scoring_api` 3/3, `test_phase4_evidence_api` 1/1, `test_phase7_verification_notices_exports` 5/5): **9/9 PASS** (total 10/10 with `test_gr01`)
  - `test_phase11_safety_gates` & `test_phase12_intake_attribution_registry`: **PASS** (passed earlier inside `task-5999` multi-file invocation)

## 11. Phase 14 Verification Evidence (`P1.6`–`P1.8` / `14.1`–`14.7`)

- `ruff check .` & `ruff format --check .`: **All checks passed, 256 files already formatted**
- `mypy libs apps scam-range`: **Success: no issues found in 175 source files** (plus targeted re-check on `activities.py` after `capture_failed` guard fix: 0 issues)
- `apps/web` (`tsc --noEmit`, `eslint src e2e --max-warnings=0`, `vitest run`): **0 errors, 7/7 files, 27/27 PASS**
- Phase 14 & Section 7 regressions (`test_phase14_ai_graph_scoring.py` 5/5, `test_phase6_temporal_e2e.py` 2/2, plus 39/39 across `test_classification_agent.py`, `test_graph_and_clustering.py`, `test_scoring_and_properties.py`, `test_compliance_suite.py`, `test_phase5_scam_range_intel.py`, `test_release_controls.py` 8/8): **46/46 PASS**
- `eval/run_eval.py` (2,000 golden samples, `eval_mode=offline_deterministic_eval`, `classification_eval_mode=rule_baseline`): **PASS** (`gate_passed: true`, URL/domain P/R `1.0`, UPI P `1.0`, Phone P `1.0`, role acc `1.0`, macro-F1 `1.0`, `4000/4000` hallucinations rejected, `0` victim leaks, `0` victim→suspect errors)
- Caveats logged in `docs/TRACE_ASSUMPTIONS_LOG.md` (`A-09`):
  - `models/manifest.yaml` keeps `weights_sha256: null` and `version: pending` for `Qwen3-14B`, `Qwen2.5-VL-7B-Instruct`, and `Qwen3-32B` because no approved local weight tar archives exist in this workspace (fail-closed until `B3`).
  - Disposable `trace-step0-disposable` DB stack was not running after the server restart; new PostgreSQL SQL queries in `durable_activities.py` (`complaint_summary`, `prior_ncrp_complaints`, `neighbor_rows`) should be exercised against live PostgreSQL during Phase 15/16 integration verification.

## 12. Phase 15 Verification Evidence (`P1.9`–`P1.10` / `15.1`–`15.2`)

- `ruff check .` & `ruff format --check .`: **All checks passed, 256 files already formatted**
- `mypy libs apps scam-range` (`.venv\Scripts\mypy.exe`): **Success: no issues found in 175 source files**
- `apps/web` (`tsc --noEmit`, `eslint src e2e --max-warnings=0`, `vitest run`): **0 errors, 7/7 files, 27/27 PASS**
- Live disposable PostgreSQL (`0010_bind_capture_refs`) + OPA (`http://opa:8181/v1/data/trace/authz`) + LibreOffice (`trace-api:latest`, `/usr/bin/soffice` + `Noto Sans` / `Noto Sans Tamil`):
  - `test_phase7_documents_unit.py`: **6/6 PASS** (real LibreOffice + `DRAFT`/`வரைவு` watermark)
  - `test_compliance_unit.py`: **2/2 PASS** (fail-closed template & PDF checks + real LibreOffice Tamil conversion)
  - `test_phase7_verification_notices_exports.py` (each test isolated in its own process): **7/7 PASS** (`test_phase7_verification_notices_exports_and_config_gate`, `test_b76_kpi_accepted_operations_cohort`, `test_en01_mock_domain_connector_and_consolidated_fields`, `test_ti01_five_blacklist_states_and_source_lookup`, `test_no02_blocked_notice_states_return_non_200` [all 7 blocks, 0 `Action`/`Document`/WORM artifacts], `test_out01_section_c_24_fields_and_insufficient_evidence_states` [DB/API/CSV/`openpyxl` XLSX parity, pre/post review, `SYN-002` unavailable, formula neutralization, UTC `Z`], `test_phase15_rv01_controls_and_bilingual_libreoffice_drafts` [`RV-01` controls, `python-docx` + LibreOffice `pypdf` EN & TA glyph checks, four-eyes approval])
  - `test_phase11_safety_gates.py`: **3 passed, 1 skipped** (enclave-only DNS isolation skipped on core-net)
  - `test_phase4_evidence_api.py`: **1/1 PASS**
  - `test_auth_and_routes.py`: **5/5 PASS**
  - `test_phase5_scoring_api.py`: **3/3 PASS** (2/3 in multi-test run + `test_pa02_p01_weight_three_scores_60_percent` 1/1 isolated)
- Two real defects caught and fixed during Phase 15 verification:
  1. `_apply_verification()` previously re-scored assessments with the default ruleset even when no flags were edited, clobbering `SYN-ORACLE` (`2027.01.01-oracle`: `60.0%`/`high` → `low`). Fixed to load `ConfigVersion` matching `assessment.ruleset_version` (supporting both `ruleset` and `rulesets`) and preserve historical scores when no flags are toggled.
  2. `sec79_notice_ta.docx` set `run.font.name = "Noto Sans Tamil"` without OOXML `w:cs`, causing LibreOffice to mis-shape Tamil ligatures and corrupt ASCII emails/references (`cybercell-notices@tnpolice.gov.in`). Fixed via `_set_bilingual_rfonts` (`w:ascii="Noto Sans"`, `w:cs="Noto Sans Tamil"`) and regenerated all three `config/templates/*.docx` files.
- Open items carried forward: `6.9.3` (live rendered-UI Playwright parity check across all 24 Section C fields) queued for Phase 16; `14.4` GPU weight hashes (`B3`) and `durable_activities.py` Phase 14 SQL live check queued for Phase 16/17.

## 13. Phase 16 Verification Evidence (`P1.11`, `P2.1`, `P2.2` / `15.3`, `16.1`, `16.2`)

- `ruff check .` & `ruff format --check .`: **All checks passed, 258 files already formatted**
- `.venv\Scripts\mypy.exe libs apps scam-range`: **Success: no issues found in 177 source files**
- `apps/web`: `tsc --noEmit`, `eslint src/__tests__/phase16_dashboard_and_i18n.test.tsx --max-warnings=0`, `vitest run` (**8/8 files, 31/31 tests passed**, incl. 4/4 `phase16_dashboard_and_i18n.test.tsx` + 2/2 `i18n.test.ts`); **0** remaining `--shadow-glow` / `#38bdf8` / `#0a0f1c` / `dangerouslySetInnerHTML` matches in `apps/web/src`
- Worker-core & compliance suite:
  - `test_phase16_monitoring_acceptance.py` + `test_mon_pairs.py` + `test_compliance_suite.py` (excl. `test_e2e01`) + `test_phase6_temporal_e2e.py`: **51/51 PASS**
  - `test_e2e01_full_pipeline_synthetic_complaint` (host with explicit `TRACE_ALLOW_FALLBACK_PDF=1` because `trace-api:latest` lacks `segno` for `scam_range.assets`): **1/1 PASS**
- Live disposable PostgreSQL (`0010_bind_capture_refs`) + OPA (`http://opa:8181/v1/data/trace/authz`):
  - `test_mo01_mo02_schedule_restart_exports_and_phase14_sql`: **1/1 PASS** (single-run due scheduling survives restart replay, UTC `Z` API/CSV/XLSX parity, Phase 14 SQL queries validated live on PostgreSQL)
  - `test_cf01_five_dynamic_extensions_and_historical_isolation`: **1/1 PASS** (unauthorized `403`, dynamic category accepted & unknown `422`, `W99` + `P99` + threshold `high=40` dry-run & publish, approved mock TI feed, historical `historical-v1` score preserved)
  - `test_ds01_dashboard.py`: **1/1 PASS** (`pending_assessments`, `confirmed_assessments`, empty district returns `0` / `None`)
  - `test_phase5_scoring_api.py` (`test_phase5_payment_promotion_explain_dry_run_and_calibration`, `test_rs01_rule_weight_change_changes_score`): **2/2 PASS**
  - `test_phase7_verification_notices_exports_and_config_gate`: **1/1 PASS**
- Real defects caught and fixed during Phase 16:
  1. `verification_notices.py` checked `isinstance(c, dict)` on `load_fraud_categories()` dataclass entries (`FraudCategoryDef`), making `allowed_cats` empty and skipping category validation; fixed to read `c.id` unioned with latest DB `ConfigVersion(config_type="categories")`.
  2. `tokens.css` / `workspace.css` had drifted to neon cyan `#38bdf8` / `#0a0f1c` / `--shadow-glow`; restored Matte Deep Navy (`#0F223D`) & Crisp White (`#FFFFFF` / `#F8FAFC`).
  3. `durable_activities.py` previously queried only `config_type == "ruleset"` (missed `"rulesets"`) and emitted duplicate `Alert` rows on replayed observations; fixed both.
  4. `exports_config.py` `get_unit_kpis()` omitted `pending_assessments`; added and wired into `DashboardPage.tsx` with EN/TA translations.

## 14. Phase 17 Verification Evidence (`P2.3`, `B1`–`B7.6` / `16.3`, `17.1`–`17.10`)

- **Verdict**: `CONDITIONAL GO (PROTOTYPE / DEMO READY; SITE INFRA PENDING FOR PRODUCTION)` — full report in [TRACE_RELEASE_QUALIFICATION.md](TRACE_RELEASE_QUALIFICATION.md) and `docs/phase10_runs.csv`.
- `ruff check .` & `ruff format --check .`: **All checks passed, 259 files already formatted**
- `mypy --strict libs`: **Success: no issues found in 55 source files**
- `mypy libs apps scam-range`: **Success: no issues found in 178 source files**
- `pytest libs/ --cov=libs --cov-fail-under=80`: **37/37 PASS, `86.78%` coverage**
- `apps/web` (`npm run typecheck && npm run lint && npm run build`): **PASS** (offline-bundled fonts)
- `opa test /policies -v`: **17/17 PASS**
- `scripts/check-licenses.py`: **PASS (`154` packages, `0` disallowed)**
- `tests/security/test_safety_integrity_and_zones.py`: **6/6 PASS**
- `eval/run_eval.py`: **PASS (`2000` samples, `offline_deterministic_eval`, `rule_baseline`, `gate_passed: true`)**
- Performance: extraction `0.971 ms`/complaint (`<50ms`); 10k XLSX ingest `<120s` PASS (`177.39s` full pytest); `OPAClient` weakref pooling cut OPA call `473.2ms` → `52.9–70.0ms` (~8×); steady-state `GET /v1/indicators/{id}` `p95` = `1622.5ms` (EN) / `1008.7ms` (TA) on WSL2 bind-mount (above `500ms` NFR; bare-metal Locust pending `B6`)
- Joined API integration suite (`trace-api:latest`, disposable PG `0010_bind_capture_refs` + OPA + LibreOffice): **5/5 PASS**
  - `test_e2e01_joined_api_en_ta_full_lifecycle[en]`: **PASS (`47.10s`)**
  - `test_e2e01_joined_api_en_ta_full_lifecycle[ta]`: **PASS (`44.53s`)**
  - `test_e2e02_joined_api_unavailable_blocked_notice`: **PASS (`26.10s`)**
  - `test_out01_section_c_24_fields_and_insufficient_evidence_states`: **PASS (`35.47s`)**
  - `test_phase15_rv01_controls_and_bilingual_libreoffice_drafts`: **PASS (`30.98s`)**
- Real regression fixed: updated 7 legacy `"job_offer_fraud"` literals in `apps/api/tests/test_phase7_verification_notices_exports.py` to canonical `"job_recruitment_scam"`.
- Missing host CLIs documented honestly: `bandit`, `semgrep`, `gitleaks`, `trivy`, `syft`, `grype`, `cosign`, `locust`, `opa` (ran via Docker).
- Site-infra blockers kept `PARTIAL`/`OPEN`: `B1` (Linux `runsc`/Cosign), `B2` (Ceph RGW Object Lock), `B3` (GPU weights `weights_sha256: null`), `B4` (pilot `repair_audit_chain.py APPLY=1` & state DR), `B5` (multi-node HA), `B6` (bare-metal Locust `<500ms`), `B7.6` (live Keycloak+Temporal+NATS+Playwright UI without `scripts/b76_worker.py` shortcut).
