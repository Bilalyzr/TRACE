# TRACE Release Qualification Report (Phase 17)

## Joined graph and release evidence

**Passed locally.** The [sanitized evidence record](registered_release_evidence.json) identifies the base revision, browser spec digest, running container images, checks and six SHA-256 values. The run used the working tree over `f35283e`, the B6 API image for both API and core worker, and the production-candidate enclave. This record is an unsigned test summary. The B1 signature exercise used a different API build.

Playwright passed 2/2 in 3.0 minutes. The separate graph API suite passed 5/5. The report validation suite passed 6/6. The first setup attempt timed out during Ceph initialization and exposed a numeric-looking NATS credential parsing failure. The rerun used string-prefixed disposable credentials and checked broker health before proceeding.

1. A browser uploaded three synthetic complaints to disposable PostgreSQL with Keycloak and OPA. Registered Temporal and NATS workers used the guarded local range and single-host Ceph RGW. All cases reached review. The unavailable case had no evidence or score. Draft requests returned 409 for all three before verification and no actions or documents were stored.
2. Two successful captures shared a synthetic payment address. The test matched the persisted shared VPA edge to the API, checked endpoint orientation against each complaint's bound capture, verified signed manifests and stored artifacts, and inspected both references in the Tamil graph view. No graph edge was seeded. This run exercises one relation type. The separate GR-02 suite covers the wider relation matrix.
3. The supervisor saw 24 Section C labels and the original complaint ID. Review and drafting retained the assessment and capture. The browser downloaded English DOCX and PDF drafts and verified hashes and file signatures. Field-by-field value checks and document parsing remain separate qualifications.
4. The fixture rotated the payment identifier and advanced the monitor due time. One matching change alert survived reload. The replacement manifest verified, the complaint required reassessment, and the prior payment edge was absent in PostgreSQL and the graph response. The second browser scenario verified connector publication and rollback.

Run from the repository root in PowerShell after preparing the candidate images described below. A successful packaged run replaces the local evidence JSON after teardown. Preserve previous evidence separately when comparing runs. A failed run does not refresh the record. No raw complaint rows, addresses, credentials, documents, or browser logs are exported into it.

```powershell
$env:TRACE_PRODUCTION_IMAGES='1'
$env:TRACE_B6_IMAGE='1'
.\.venv\Scripts\python.exe -X utf8 -B scripts/registered_lab.py
.\.venv\Scripts\python.exe -X utf8 -B scripts/b7_api_lab.py --graph
.\.venv\Scripts\python.exe -X utf8 -B -m pytest -o addopts= -q tests/security/test_registered_evidence.py
```

## B6 synthetic performance qualification

Local Docker Desktop Linux/amd64 on Windows, 12 logical CPUs and 7.6 GiB available to Docker. Working tree based on `f35283e`. The B6 API candidate `sha256:32f3b96896319ecceed66bba8bead1b3139afdf4fd8b271816b392c8cebd7986` layers the two updated API modules over the packaged API below. It has not been signed or deployed. The loader uses a separate signing key for disposable analyst tokens, a local JWKS endpoint, OPA and a disposable PostgreSQL database.

### Reproduction

Prepare the two production candidates listed below, the cached lab dependencies, and the pinned Locust image on the connected builder. Run the following independently from the repository root with the virtual environment active. Use a representative Linux host for acceptance.

```powershell
docker pull locustio/locust@sha256:18d078eb89d3f10124fb79db018c0f58a081a55af7790e2cfc484ab649c4323c
docker build --pull=false -t trace-api:b6-candidate -f scripts/b6-candidate.Dockerfile .
python -X utf8 -B scripts/b7_api_lab.py --latency
python -X utf8 -B scripts/b6_soak.py
python -X utf8 -B scripts/b7_api_lab.py --dashboard-live
python -X utf8 -B tests/load/run_extract_perf.py
python -X utf8 -B -m pytest -o addopts= -q apps/worker-core/tests/test_b6_controls.py
```

### Ingestion and capture

- The 10,000-row confirmed XLSX upload ran in 35.475 s on the original candidate and 35.432 s on the first B6 candidate run. The 120 s limit measures the ASGI upload with real database writes, excluding spreadsheet generation, schema preview and replay. Assertions covered 9,900 accepted, 50 rejected, 50 duplicates and zero new rows on replay. The loader also checked the rejection report, lookalikes and whitelist permissions. The independent extraction benchmark measured 1.090 ms per narrative on 1,000 synthetic examples. All four B6 control tests passed.
- An initial unpaced load stopped with F08_HTTP_4XX_FORBIDDEN. The exact HTTP status was unavailable. The revised driver preserves the proxy limits and reports HTTP status on failures. It issued five bursts of ten signed jobs, with 61 seconds between completed waves on one synthetic domain. Fifty captures completed in 298.41 s. Nearest-rank p95 was 11.946 s and maximum 15.060 s against the 90 s ceiling. All ten distinct enclave signing keys participated, with counts 2, 2, 3, 4, 4, 4, 5, 6, 10 and 10.
- The soak exercised actual NATS JetStream subscribers, isolated origin and proxy networks, Chromium capture, local evidence storage and signed result verification. It checked job correlation, HTTP status, URL, manifest hash presence and artifacts. It did not measure sustained saturation, ten simultaneous active browsers, Temporal dispatch, site RGW throughput or gVisor overhead.

### Indicator detail

Locust 2.37.14 used 20 simulated analysts, five starts per second, 0.5–2 s think time and a 60 s run. It paired English and Tamil Accept-Language headers across 100 indicator IDs from the benchmark database. Only HTTP 200 responses matching the requested indicator and containing complaint references count as successes. The gate requires no errors, at least 100 successes per language and nearest-rank p95 below 500 ms for each language. The endpoint returns language-neutral JSON. Browser localization is checked separately.

| Configuration | English successes / p95 | Tamil successes / p95 | Result |
| --- | --- | --- | --- |
| Original candidate, one process, pytest NullPool | 342 / 1,057.74 ms | 341 / 1,002.25 ms | Failed |
| B6 candidate, four processes, pytest NullPool | 390 / 934.16 ms | 389 / 826.33 ms | Failed |
| B6 candidate, four processes, production pooling | 429 / 157.25 ms | 429 / 152.54 ms | Passed locally |

The final corpus upload took 50.972 s. All three setup tests passed, including cache refresh. There were zero failed HTTP requests in all three runs. Individual responses reached 1,070 ms English and 1,084 ms Tamil even in the passing run. The pooled run took place after the capture soak, with some overlap with the separate browser lab. The timing change cannot be attributed solely to pooling. Repeat under simultaneous capture load on representative hardware.

Both dashboard Playwright scenarios passed. The browser lab used its own two-case fixture, Keycloak and the working-tree API. Clicking through to the localized complaint ID and matching record took 325/207 ms in English and 266/162 ms in Tamil for pending/confirmed records. These are smoke checks, not percentile estimates.

The initial load tests overlapped with other lab activity. The HTTP service now excludes the pytest-only NullPool setting and checks that pooling is enabled before timing. Compose defaults to four API processes, configurable via TRACE_API_WORKERS. Only parsed static whitelist content is cached. Changes to the file invalidate the parsed value and database decisions remain live.

## B1 synthetic Linux qualification

**Partial. Hold production promotion.** Working tree based on `f35283e`, Docker Desktop Linux/amd64. The lab uses the production candidates below. The connected setup builds the verifier and caches a registry image. Signing runs on an internal network with a private TLS registry, separate ephemeral image and archive keys, and no transparency log. The registry, keys and test volume are disposable. No site keys, public registry uploads or persistent release signatures were used.

```powershell
docker pull registry@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373
docker build --pull=false -t trace-b1-lab:local -f scripts/b1-lab.Dockerfile scripts
.\.venv\Scripts\python.exe -X utf8 -B -m pytest -q -o addopts= tests/security/test_release_controls.py
.\.venv\Scripts\python.exe -X utf8 -B scripts/b1_lab.py --synthetic
```

Both images imported their service modules under UID 1000 with only loopback, a read-only root, zero effective, permitted and bounding capabilities, no new privileges, seccomp filtering and no Docker socket. Mock connectors were disabled. These were Linux runc probes. Running `scripts/b1_lab.py` without `--synthetic` correctly exited 1 before signing because this Docker daemon has no runsc handler. Re-run without the flag on a provisioned Linux host. The default command still uses disposable keys.

Cosign verified both exported single-platform OCI manifests by digest and rejected an unrelated public key for each. Skopeo converted the saved Docker images to OCI. These signatures apply only to the following synthetic registry digests.

| Candidate | Signed OCI manifest SHA-256 |
| --- | --- |
| API | `177b1fd4e61450222147795712318f7ca0aea8808066e01fcc333fcaab7ea7c7` |
| Enclave | `f42db365cb4ca6db0fe4786e3dc8898b972095b0a961057d2f322c6784ae51a5` |

The isolated verifier ran with `--network none` and confirmed only loopback was present. It verified the signed two-image tar, both checksum inventories, locked manifest digests and Linux/amd64 platform. An unrelated key and a modified archive were both rejected before extraction. This fixture contains a synthetic asset instead of the complete site models, wheels, datasets and operator images.

Compare these observed binary hashes with an independently approved tool inventory.

- Cosign 2.4.3 — `37db5533587f87c2f9225c5896b39e1ee238205e3a71ba9ff9f0c84a2fd14474`
- Skopeo 1.18.0 — `cd21ffca595f2cc926b7181249f8a08ca3d3f6b01242b1d520485cfafd5fed23`

All 15 release-control tests passed, including unsafe archive rejection, incomplete inventory, OCI blob names, Compose volume separation, scanner outage and missing signer controls. Production acceptance still requires approved tool digests, the disconnected runner and provider mirror, district and state server-side validation, the complete reviewed release inventory and independently trusted signatures.

## Packaged API and enclave candidates

Working tree based on `f35283e`, including local edits. Both production Dockerfiles built on Docker Desktop. The candidates ran as UID 1000 and each discovered ten connector plugins in network-disabled import checks.

| Local image | Image ID |
| --- | --- |
| `trace-api:production-candidate` | `sha256:18731889df6611de5c80005fa7e2c8f5128cbcdad8ec5ec4a0fd7c2f51a8388c` |
| `trace-worker-enclave:production-candidate` | `sha256:40fc523369a2a8c841abc7e24fbb7ee041c680f45a1f8e007927f2c46f484bf9` |

Reproduce from the repository root in PowerShell. Record new digests after rebuilding because upstream dependencies may change.

```powershell
docker build --pull=false -f apps/api/Dockerfile -t trace-api:production-candidate .
docker build --pull=false -f apps/worker-enclave/Dockerfile -t trace-worker-enclave:production-candidate .
$env:TRACE_PRODUCTION_IMAGES='1'
.\.venv\Scripts\python.exe -X utf8 -B scripts/registered_lab.py
```

Playwright passed both tests in 2.8 minutes. The API image ran migrations, the API and the registered core worker. The enclave image ran its registered worker. No host application code or copied SDK was mounted into those services. The lab provided synthetic fixtures, policy, test credentials, local object storage and a guarded local range.

1. **E2E-01/02** uploaded two synthetic complaints. One returned evidence and the second returned F01_UNAVAILABLE with no score or evidence. Before human review both notice attempts returned 409 with zero action and document rows. Tamil supervisor review completed the successful operation. The English draft returned DOCX and PDF. Downloads matched their recorded SHA-256 digests and file signatures. Advancing the test monitor produced one matching payment-change alert with distinct captures. Both values survived reload and the case required reassessment.
2. **CF-01** authenticated a configuration administrator, published an enabled baseline for `internal_ccw`, disabled it and rolled back. A new Python probe inside the running enclave verified the mount was read-only and read true, false and true through the packaged connector library. This measured configuration visibility, not an external lookup.

The synthetic lab did not deploy or push images, qualify a site runtime, sign artifacts, run a workload soak or validate graph provenance in the same workflow. The browser checked file signatures and hashes. Full document parsing is covered separately. Vite reported a chunk-size warning.

## Connector and privacy qualification

Working tree based on `f35283e`, local Docker Desktop, synthetic data only. The incremental qualification build reused the installed Chromium and LibreOffice toolchain. Image `trace-b4-release:local` and `trace-b4-release:cf01` both identify `sha256:d87d5506b28e4030844bc9be1b1e27c55d86dfb4bfbff23d50d9773f2b5e5039`. The previous local image is preserved as `trace-b4-release:before-cf01-7511e8a3`.

From the repository root with the virtual environment active, reproduce with a separate candidate tag in PowerShell.

```powershell
docker build --pull=false --build-arg BASE=trace-b4-release:before-cf01-7511e8a3 -f scripts/b4-refresh.Dockerfile -t trace-b4-release:recheck .
$env:TRACE_DASHBOARD_IMAGE = "trace-b4-release:recheck"
python -X utf8 -B scripts/b7_api_lab.py --dashboard
python -X utf8 -B scripts/privacy_lab.py
docker compose --env-file .env -f deploy/compose/docker-compose.yml config --quiet
```

- **CF-01** passed all 10 API tests with eight warnings, including deprecations and a non-writable pytest cache. A network-disabled discovery check found ten plugins including both mock connectors. The API and a separate enclave probe used UID 1000 on an internal bridge with disposable PostgreSQL and OPA. The API wrote `/var/lib/trace/connectors/feed.json`. The reader verified a read-only mount and observed the mock blacklist result appear after publish and disappear after rollback. Only the test probe script was mounted in the reader. No package metadata or application source overrides were used. The operational mock rejection test also passed.
- **Privacy** passed on an isolated internal Docker bridge. Synthetic CSV intake supplied private email, payment ID, narrative and complaint ID markers plus an approved local URL. Instrumentation captured two Chromium requests, three origin requests, a signed enrichment request and response, and one local inference POST. The actual mitmproxy guard saw the fixture URL. Each boundary had a positive control. No private marker occurred in captured traffic or container output, and the proxy observed no mutating submission. The scanner also rejected double-encoded marker controls. Raw requests stayed ephemeral.
- **Scope** covers local component integration. The harness passes the promoted URL into the collector and invokes the signed enrichment handler directly with offline DNS, RDAP and TLS fixtures. Claim detection uses the real inference client and a local synthetic responder. The run excludes external feeds, model quality, deployed NATS delivery and production traffic. Compose configuration validation passed. The separate candidate builds and volume checks are recorded above. No running site services were updated.

## Dashboard and dynamic configuration

DS-01 and CF-01 on the working tree based on `f35283e`. Run from the repository root with the project virtual environment active.

- `python scripts/b7_api_lab.py --dashboard` passed 10 tests with 7 warnings. These covered metrics, category validation, a content rule, payment flag P99, a high-risk threshold change from 65 to 40, offline mock feeds, denied writes and restores, and restoration under new version tags. The worker scoring engine classified the 60-point fixture as high under the new threshold and medium after rollback. The original assessment retained score 10 and version `historical-v1`.

- `python scripts/b7_api_lab.py --dashboard-live` passed both Playwright scenarios with disposable PostgreSQL, OPA and Keycloak. English and Tamil views showed two scoped indicators, one pending and one confirmed, scores unavailable and 85%, and a monitoring link. Both complaint links opened the expected records. A second district had zero records. A simulated KPI 503 displayed an error. The administrator published in English and restored in Tamil with fresh authentication and reload checks.
- G1 uses the provisional 30-minute baseline per completed investigation. A 10-minute verification saved 20 minutes. G3 counts accepted collection operations verified by a human within four hours of enqueue, including the boundary. One timely verification and one pending operation gave 50%.
- The original dashboard run used a temporary metadata mount. The [connector and privacy rerun](#connector-and-privacy-qualification) supersedes that workaround.

## Graph validation

GR-02, working tree based on `f35283e`. Both commands run from the repository root with cached Docker images and disposable synthetic data.

- `.venv\Scripts\python.exe -X utf8 -B scripts/b7_api_lab.py --graph` passed five tests. Coverage includes technical relationships, suppression, empty and populated history, unauthorized analyst decisions, same-unit cross-district denial, competing decisions and invalidation of stale review versions when evidence changes.
- `.venv\Scripts\python.exe -X utf8 -B scripts/b7_api_lab.py --graph-live` passed one Chromium scenario with Keycloak, OPA and PostgreSQL. The [live test](../apps/web/live/graph.spec.ts) inspected source and both capture references for IP, historical IP, nameserver, certificate, registrant, merchant ID, VPA, redirect, page reference, favicon, DOM, screenshot and content embedding relationships. The commodity-only pair produced no edge. The supervisor approved one hypothesis and rejected another. Both rationales persisted on reload, and the rejected edge disappeared from the active graph. A graph read in the other district returned 403.

The browser lab supplies synthetic measurements and capture references to the worker's graph extraction and persistence code. It validates technical correlations, not common ownership. It does not collect live intelligence or exercise the full intake-to-graph path.

## Monitoring validation

The separate registered-worker run (`.venv\Scripts\python.exe -X utf8 -B scripts/registered_lab.py`) passed one Chromium scenario in 2.2 minutes. The fixture changed a payment identifier. The test advanced the due time, observed one matching alert through the API and verified both values on screen and the changed value after reload. The other dimensions were tested at the scheduler and persistence boundary.

MO-01/02 on the working tree based on `f35283e`. Run `.venv\Scripts\python.exe -X utf8 -B scripts/b7_api_lab.py --monitoring` using cached images. The isolated PostgreSQL and OPA suite passed 19 tests. The web suite passed 40 tests, including the availability display mapping and filter request. TypeScript and Ruff passed.

The [scheduled matrix](../apps/api/tests/test_phase16_monitoring_config_dashboard.py) starts at 2027-01-01 10:00 UTC. Two scheduler calls compete at 16:00 UTC and a new Python process replays the same tick. Each of 14 due jobs has one queued operation. The test substitutes synthetic snapshots for collection and calls the production persistence function. It checks both capture references, changed field, values, source and timestamp. It reconnects before reading alerts and comparing severity-filtered CSV and parsed XLSX rows with the API.

| Scenario | Persisted alerts |
| --- | --- |
| IP, DNS, hosting, registrar, certificate | 1 per isolated change |
| Page content, payment gateway, payment identifier | 1 per isolated change |
| Newly related domain, blacklist status, outage | 1 per isolated change |
| Recovery at 22:00 UTC | 1 recovery |
| Unchanged, below threshold, missing registrar, replay | 0 additional |

New assessments of non-whitelisted URLs and domains start monitoring during pending review. Deferred review keeps monitoring active. Rejection and benign disposition disable it. Monitoring does not grant notice eligibility. This path does not backfill historical records that never received a monitor job. Missing sources and page outages are excluded from the affected comparisons. The live worker suppresses whitespace-only DOM changes. The ratio threshold applies when the observation supplies a change ratio.

## Notice validation

NO-01/02 on the working tree based on `f35283e` including OUT-01. Run `.venv\Scripts\python.exe -X utf8 -B scripts/b7_api_lab.py --notices`. All 15 API and regression tests passed on disposable PostgreSQL and OPA with LibreOffice. Four Starlette HTTP 422 deprecation warnings remain. Pytest ran on an internal Docker bridge. An SMTP connection guard recorded no delivery attempt during the joined notice flows.

- Parsed English and Tamil DOCX and PDF drafts. Checked complaint, target and resolved URLs, justification marker, evidence digest, file hashes and annex version. Corrupted PDF reads blocked download and approval. Distinct legal review finalized the same document set. Verifier, drafter and replay attempts failed.
- Pending, rejected, benign, unsupported, missing-template, unauthorized and stale requests created no new actions, documents or local evidence files. A separate material-change check also verified unchanged action and document counts.
- From `apps/web`, `node node_modules/@playwright/test/cli.js test trace-workflow.spec.ts --workers=1` passed both Chromium demo languages. All 39 Vitest checks and TypeScript passed. The browser uses synthetic demo state. The API tests use signed fixtures and simulate worker completion. Production identity and delivery infrastructure were outside this run.

## OUT-01 supplemental validation

Passed 15 API and regression tests, six Chromium tests and 12 focused web unit tests. TypeScript and Ruff passed. Four API warnings concerned Starlette's deprecated HTTP 422 constant.

Working tree based on `f35283e`, with migration `0011_mention_input_url`. The [four-state oracle](../apps/api/tests/out01.json) follows the [organizer's Section C guide](../TRACE_HACKATHON_REQUIREMENTS.md#output-oracle-for-section-c-24-fields).

- Use `.venv\Scripts\python.exe -X utf8 -B scripts/b7_api_lab.py --out01` with cached Docker images. The API fixture ingests CSV, seeds signed evidence and deterministic scoring inputs, simulates workflow completion, and checks persisted source data, detail JSON, CSV and parsed XLSX. The English case uses exact SYN-001. The Tamil intake variant checks mixed-case URL preservation. Older mentions without a stored URL fall back to the canonical value.
- SYN-001 uses frozen capture time 2027-01-01T10:00:00Z. P02 alone triggers, giving 50% by count, 60% by weight, High risk and independent AI confidence 0.80. Confirmation preserves AI categories. A later capture without verified artifacts leaves the earlier review visible, sets current evidence availability to No and returns the recommendation to Verify. The separate unavailable case has unknown risk.
- From `apps/web`, run `node node_modules/@playwright/test/cli.js test out01.spec.ts compliance-acceptance.spec.ts --workers=1`. Six Chromium tests passed. The browser uses the four fixture projections in the demo store and checks all 24 displayed values in English and Tamil. This is separate from the registered-worker run and does not qualify a deployment.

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
