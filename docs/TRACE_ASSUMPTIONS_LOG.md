# TRACE Assumptions, Ambiguities & Baseline Deviations Log

Initialized during **STEP 0** on baseline `main @ 950dc1c`.
Per `docs/.antigravity/rules.md` rule 5, no requirement ambiguity is altered silently; every assumption, fixture choice, and environment constraint is recorded here for audit traceability.

---

## A-01 — Planted `C15` / `C16` Flag IDs for the `SYN-001` Oracle
- **Source ambiguity**: `TRACE compliance audit and implementation plan.docx` (p. 19) notes that `TRACE_HACKATHON_REQUIREMENTS.md` requires exact seeded flag IDs and counts for `C15` (Payment Red Flags) and `C16` (Website Red Flags) without prescribing literal rule IDs in the oracle table.
- **Decision locked in `eval/fixtures/syn001_manifest.yaml`**:
  - Acceptance ruleset `syn001-oracle-v1` (`version: 2027.01.01-oracle`) defines two applicable payment rules:
    - `P01` ("Anonymous fund transfer mechanism", `weight: 3`, **triggered = true**)
    - `P02` ("Payment directed to a personal/individual bank account", `weight: 2`, **triggered = false**)
  - `C15` Payment Red Flags: `["P01"]`, count `1` (out of `2` applicable).
  - `C16` Website Red Flags: `[]`, count `0` inside the 2-rule oracle so overall risk remains exact: Raw `1/2 = 50%`, Weighted `3/5 = 60%`, Risk Level `High` (`50–74`).
  - Full-catalog website/domain/content/intelligence flags (`D01`–`D09`, `C01`–`C11`, `I01`–`I07`) and all 16 payment flags (`P01`–`P16`) are evaluated separately under `RS-01`/`RS-02`/`PA-01` using `config/rulesets/tn-ccw-default.yaml`.
- **Legacy fixture drift (NOT modified in STEP 0)**: `apps/api/tests/fixtures/seed_syn.py` currently seeds `https://syn001.example.in/jobs/apply` with `risk_score: 82.0` and `flags_triggered: ["P01", "P04", "P09", "W03", "D01"]` (`W03` does not exist in `config/rulesets/tn-ccw-default.yaml`), plus a separate `SYN_ORACLE` (`https://syn-oracle.example.in/jobs/apply`). Reconciliation is scheduled for Phases 11–16 (starting with `11.1`/`14.1`–`14.3`/`15.1`).

---

## A-02 — Project-Specific KPI Definitions (`G1` and `G3`)
- **Context**: `G1` and `G3` are internal TRACE pilot metrics (validated separately from organizer functional requirements per `.docx` p. 42).
- **Locked definitions**:
  - **`G1` (Analyst Effort Saved)**: Uses a provisional manual baseline of **30 minutes** per completed investigation.
  - **`G3` (High/Critical SLA)**: Counts accepted collection operations whose human verification completes within **4 hours (`<= 4h`) of enqueue time**.

---

## A-03 — Baseline Unit Suite Count (`58` Observed vs. `59` Stated in Audit DOCX)
- **Observed command results at `main @ 950dc1c`**:
  - `U1` (`test_compliance_suite.py -k "in01 or gr02 or rs02 or mo01 or mo02 or ca01"`): `16` passed (exit `0`)
  - `U1P` (`test_compliance_suite.py -k pa01`): `1` passed (exit `0`)
  - `U2` (`test_capture_compliance.py`): `1` passed (exit `0`)
  - `U3` (`test_scoring_and_properties.py` + `test_extract_and_properties.py` excluding property tests): `8` passed (exit `0`)
  - `U4` (`test_safety_integrity_and_zones.py` + `test_graph_and_clustering.py` + `test_rgw_policy.py` excluding integration tests): `7` passed (exit `0`)
  - `U5` (`test_b4_contracts.py`): `10` passed (exit `0`)
  - `U6a` (`test_mon_pairs.py`): `12` passed (exit `0`)
  - `U6b` (`test_phase6_temporal_e2e.py -k monitoring_tiers`): `1` passed (exit `0`)
  - `U7a` (`test_enclave_unit.py -k offline_asn`): `1` passed (exit `0`)
  - `U7b` (`test_phase7_documents_unit.py -k addressee_directory_resolution`): `1` passed (exit `0`)
- **Sum**: `16 + 1 + 1 + 8 + 7 + 10 + 12 + 1 + 1 + 1 = 58` passed (matches the individual table rows in `.docx` pp. 2–3; the `.docx` prose summary writes `59`).
- **`X1` status**: Running `X1` (`libs/trace_connectors/tests/test_connectors.py::test_connector_discovery_defaults_and_ti5_invariant` and `libs/trace_agents/tests/test_runtime_and_attribution.py -k span_grounding`) under normal `uv run python -m pytest` **passed (`2 passed, 2 deselected`, exit `0`)**. The Windows asyncio `socketpair()` failure seen in the `.docx` audit only occurred under that audit's custom stdin harness that blocked sockets; no production code change was required.
- **Total green baseline in STEP 0**: `58 (U1–U7) + 2 (X1) = 60` passed.

---

## A-04 — Phase 11–17 to Audit DOCX Stage/Work-Package Mapping
- The audit plan `.docx` numbers engineering work packages as Stages 1–8 (`P0.1`–`P0.6`, `P1.1`–`P1.11`, `P2.1`–`P2.3`, and Phase 10 `B1`–`B7.6`). It does not contain literal `11.1`–`17.10` identifiers.
- `docs/TRACE_COMPLETION_TRACKER.md` maps those exact work packages sequentially into Phases 11–17:
  - **Phase 11 (Stage 1 — Safety)**: `11.1` = `P0.1`, `11.2` = `P0.2`, `11.3` = `P0.5`
  - **Phase 12 (Stage 2 — Decision & Recovery Integrity)**: `12.1` = `P0.3`, `12.2` = `P0.4`, `12.3` = `P0.6`
  - **Phase 13 (Stage 3 — Data Acquisition)**: `13.1` = `P1.1`, `13.2` = `P1.2`, `13.3` = `P1.3`
  - **Phase 14 (Stage 4 — Intelligence)**: `14.1` = `P1.4`, `14.2` = `P1.5`, `14.3` = `P1.6`, `14.4` = `P1.7`, `14.5` = `P1.8`
  - **Phase 15 (Stages 5–6 — Consolidated Output & Official Workflows)**: `15.1` = `P1.9`, `15.2` = `P1.10`, `15.3` = `P1.11`
  - **Phase 16 (Stage 7 — Application Acceptance)**: `16.1` = `P2.1`, `16.2` = `P2.2`, `16.3` = `P2.3`
  - **Phase 17 (Stage 8 — Phase 10 Qualification)**: `17.1` = `B1`, `17.2` = `B2`, `17.3` = `B3`, `17.4` = `B4`, `17.5` = `B5`, `17.6` = `B6`, `17.7` = `B7.1`, `17.8` = `B7.2+B7.3`, `17.9` = `B7.4+B7.5`, `17.10` = `B7.6`

---

## A-05 — Disposable Windows Docker Stack Environment Notes
- **Separation from operational containers**: All STEP 0 integration checks use an isolated Docker Compose project (`trace-step0-disposable`) with dedicated networks (`disp-core-net`, `disp-enclave-net`, `disp-range-net`, all `internal: true`), separate volumes, and CSPRNG runtime credentials stored outside the git repository. Running `trace-*` operational containers were not modified.
- **No `runsc` (gVisor) on Windows Docker Desktop host**: Available runtimes are `io.containerd.runc.v2`, `nvidia`, and `runc`. For the disposable Windows stack, `mitmproxy-guard` runs under `runc` with `cap_drop: [ALL]`, `no-new-privileges:true`, and `user: 1000:1000`. Production Linux compose keeps `runtime: runsc`.
- **Internal bridge networking on Windows Docker Desktop**: Because `disp-core-net`, `disp-enclave-net`, and `disp-range-net` have `internal: true` (verified zero external internet egress: `1.1.1.1:443` fails with `OSError`), Windows host loopback bindings are unreachable from the host OS. In-network verification and integration tests execute from inside containers attached to the isolated networks (preserving zero egress).
- **LibreOffice headless renderer**: Not installed on the Windows host; `trace-api:latest` ships **LibreOffice 26.8.3.1 680(Build:1)**, used via the disposable `libreoffice-evidence` container mounted with `disp-evidence-data`.
- **Cached image migration lag**: `trace-api:latest` (built 2026-12-24) contains Alembic revisions `0001`–`0008`. Disposable `trace_test` was migrated to head (`0009_compliance_fields`) by bind-mounting the repo's `apps/api/db` read-only. Rebuilding images is deferred until feature phases require it.
- **Keycloak realm startup latency**: `quay.io/keycloak/keycloak:26.0` cold-booted Quarkus + realm import in ~177s before returning HTTP `200` on `/realms/trace`.

---

## A-06 — Pre-Existing Working Tree Observations (Untouched in STEP 0)
- `D TRACE_HACKATHON_REQUIREMENTS.md.txt`: Already deleted in the working tree prior to STEP 0; left unstaged and untouched. (`TRACE_HACKATHON_REQUIREMENTS.md` remains intact.)
- `?? docs/.antigravity/rules.md`: Pre-existing untracked persistent rule file; left untouched and NOT modified or committed with STEP 0 files unless explicitly requested.

---

## A-07 — Phase 12 Intake, Narrative Promotion, Synthetic Fixture Gating & Cross-District ABAC
- **Synthetic fixture identifiers (`eval/fixtures/syn001_manifest.yaml`)**: `trace-fixture.test`, `trace-unavailable.test`, `victim@demo`, and `reported@demo` use reserved non-PSL / dotless domains. They are accepted strictly when `TRACE_SYNTHETIC_RANGE=1` in `libs/trace_extract/src/trace_extract/{validators,extractor}.py`; production defaults reject them unconditionally (verified by `test_production_rejects_synthetic_fixture_tokens_by_default`).
- **Narrative-only payment/personal indicators**: Unattributed payment/personal indicators (`upi_vpa`, `bank_account`, `ifsc`, `crypto_address`, `payment_link`, phone, email, social handles) are never silently dropped and never blindly promoted as `suspect` into `indicator` or sent to the Collection Enclave. Instead, `apps/worker-core/src/trace_worker_core/ingest.py` emits them in `review_mentions` (`mention_role='unknown'`, `indicator_id=NULL`, exact `span_start`/`span_end`), persisted into `mention` for analyst review and explicit promotion/reclassification via `PATCH /v1/complaints/{id}/mentions`. Trusted institutional references (`gov.in`, `nic.in`, curated `trusted_domains.yaml`) encountered outside `suspect_details` are persisted as `mention_role='platform_reference'` (`indicator_id=NULL`).
- **Cross-district ABAC on shared canonical indicators**: Because `indicator` enforces `UNIQUE(indicator_type, canonical_value)`, a non-owning district holding an in-scope non-victim `mention`/`complaint` link sees the indicator in `GET /v1/indicators`, `POST /v1/complaints/search`, and `POST /v1/lookalikes/check` with strictly scoped distinct `complaint_count` and `shared_across_districts` boolean (no foreign district names or complaint IDs). On `GET /v1/indicators/{id}`, non-owning linked districts receive a safe read-only view (`complaint_ids` scoped to caller, `evidence_available: false`, `evidence_status: "unauthorized_role"`, `notice_blockers: ["cross_district_shared_read_only"]`); unlinked districts continue to receive `403`.
- **Distinct complaint counting (`GR-01`)**: `indicator.complaint_count` is reconciled via `COUNT(DISTINCT mention.complaint_id)` over non-victim mentions (`is_victim_pii = false AND mention_role <> 'victim'`), eliminating additive overcounting on re-attribution or duplicate mention submissions.
- **Language detection refinement (`EXT-8`)**: `detect_narrative_language` strips URLs, emails/handles, and standalone technical acronyms (`UPI`, `OTP`, `KYC`, etc.) before counting Latin prose words, preventing Tamil narratives that cite a URL/email from being misclassified as `mixed`.
- **Local contextual attribution (`6.3.6`)**: Phase 12 verifies `ExtractionAttributionAgent` end-to-end using the local tool-free constrained-JSON runtime + span-grounding validator with a deterministic mock LLM client; live local Qwen3 weights/GPU qualification remains scheduled for `14.4` / Phase 17 `B3`.

---

## A-08 — Phase 13 Capture, Connector Config Propagation, Domain Age, TI Source Binding & Payment Context
- **DNS failure detail code**: `apps/worker-enclave/src/trace_worker_enclave/collector.py` returns `(FailureCode.F03_DNS_NXDOMAIN, "dns_nxdomain")` for DNS resolution errors (vs. `"dns_failure"` wording in `eval/fixtures/syn001_manifest.yaml` `CA02-10`). Existing code value `"dns_nxdomain"` is preserved to avoid breaking existing contracts/tests.
- **Zone-safe runtime connector config handoff (`TRACE_CONNECTORS_CONFIG_PATH`)**: Config Console (`PUT /v1/config/connectors` and rollback) validates connector entries and atomically writes resolved toggles to `TRACE_CONNECTORS_CONFIG_PATH` after DB commit so `worker-enclave` (`load_connectors_overrides()`) picks them up with zero Core DB access and zero `COL-12` payload expansion. Mock connectors (`mock_domain_intel`, `mock_blacklist`) are rejected with `422` on write and stripped on read unless `TRACE_ENABLE_MOCK_CONNECTORS=1` and `environment != "prod"`.
- **`mock_domain_intel` observation separation**: Enricher emits `observation_type="domain_intel"` (not `"threat_intel"`) for `mock_domain_intel`, and `durable_activities.enrichment()` excludes `ti:mock_domain_intel` from blacklist matching so domain-fixture hits never falsely trigger `reported` blacklist status.
- **Unified domain age (`C09`) & `C07`/`C08` observation binding**: `apps/api/src/trace_api/compliance.py` provides `compute_domain_age_days()` (honoring `TRACE_FROZEN_CLOCK_UTC` when set, returning `None` when missing) and `select_matching_blacklist_observation()` (matching `blacklist_state` to `indicator.blacklist_status` so `C08` always cites the exact observation backing `C07`).
- **Temporal `analyze_payment_activity` signature**: To avoid `temporalio` Python SDK falling back to `dict` decoding for `CaptureOutcome` when trailing optional `| None` parameters are added, `workflows.py` sequences `analyze_content_kit_activity` before `analyze_payment_activity` and attaches `_claimed_entity`/`_claimed_category` to `cap.page_flags`, while `CoreWorkflowActivities.run_payment_analysis()` exposes explicit keyword args for `durable_activities.py` and direct callers.
- **Live Playwright enclave crawl (`6.5.1`–`6.5.4`)**: Kept `PENDING` until a live `worker-enclave` Playwright Chromium crawl executes against `scam-range` (`http://trace-fixture.test/job` → `/job-info`) in Phase 16/17 (`E2E-01`/`B6`). Phase 13 verifies all 10 failure classifications (`CA-02`), signed failed-capture manifest verification (`require_dom=False`), `warc`/`qr_`/`ocr_` clean allowlist, `E2E-02` Temporal workflow, and evidence verification API (`test_phase4_evidence_api`).

---

## A-09 — Phase 14 Model Manifest Pinning, Classification Modes & Grounded Scoring
- **`models/manifest.yaml` `weights_sha256: null` kept fail-closed**: No real multi-GB `Qwen3-14B`, `Qwen2.5-VL-7B-Instruct`, or `Qwen3-32B` weight archives exist in this workspace or have been independently reviewed/packaged via `scripts/package_model.sh`. Non-secret upstream metadata (`license: Apache-2.0`, `weight_format: safetensors`, `tokenizer`, `quantization: pending-hardware-profile`, `reviewer: pending`, `revision: null`) is populated, while `weights_sha256` stays `null` and `version` stays `pending` so `scripts/check_release_inputs.py` and `POST /v1/models/promote` remain strictly fail-closed until real archives are hashed on the target GPU host (Phase 17 `B3`). Zero SHA-256 hashes were fabricated.
- **Explicit classification provenance (`mode` & `model_version`)**: `ClassificationSummary` records `"llm"`, `"mock_fixture"`, `"deterministic_fallback"`, `"fallback_validation_failed"`, or `"unavailable"`. No fake `evd-<id>` citation is ever fabricated in `update_graph_and_cluster` or `run_classification`; missing evidence routes cleanly to `mode="unavailable"`, `confidence=0.0`, `evidence_ids=[]`.
- **Offline vs. live evaluation (`eval/run_eval.py`)**: Reports explicitly emit `eval_mode` (`"offline_deterministic_eval"` vs. `"live_local_llm"` via `--llm-base-url`) and `classification_eval_mode` (`"rule_baseline"`), ensuring CI deterministic gating is never confused with real local model qualification.
- **No history-count proxies in scoring (`run_scoring`)**: `linked_blacklisted_domains`, `linked_malicious_infra`, `cohosted_suspicious_count`, and `reused_payment_id_count` now derive strictly from persisted `edge`/`indicator`/`mention`/cross-indicator `workflow_operation.signals` evidence (defaulting to `0`/`False` when absent). Failed captures suppress content/payment inputs and keep insufficient evidence as `Unknown`/`Unavailable`, never `0%`.
- **WHOIS redaction suppression & page-reference expansion (`GR-02`)**: `edges.py` suppresses `shared_registrant_pattern` matches on privacy-redacted placeholders and adds explicit `"source"` provenance to every edge. `durable_activities.hydrate()` expands `page_references` beyond download links to all external DOM `href`/`src`/`action` hosts.
