# TRACE Release Qualification Report (Phase 17)

## P1 payment and risk scoring

Working tree over `66de49f` on Windows. Passive analysis used synthetic text,
HTML and generated QR bytes. No payments were initiated.

| Check | Result |
| --- | --- |
| PA-01 modes | UPI, UPI QR, bank transfer, IMPS/NEFT/RTGS, cards, net banking, gateway, wallets, crypto, gift cards/vouchers, payment links, QR payments, international and other. The QR decoder recovered a non-routable fixture identifier. |
| PA-01 flags | All 16 positives triggered their configured rule with an explanation. All 16 controls left the corresponding rule untriggered. Missing authorization source required verification. |
| PA-02 | Detail, CSV, parsed XLSX and a fixture-backed workbench table covered all 11 B(h) fields. Missing evidence produced an unknown result and blank exported percentage. |
| RS-01 | One of two applicable rules triggered, giving 50% raw and 3/5 weighted (60%, High). An authorized weight-change test moved 50% to 71.43%. Separate version replay preserved the original score, level and input digest. |
| RS-02 | Deterministic recommendations distinguished job and loan offers, a whitelisted benign page, conflicting claims and insufficient information. A failed capture remained unavailable. The joined API kept the AI recommendation separate from human review. |

The two-rule P01 scoring fixture is separate from the joined P02 fixture
where anonymous transfer is false. The English and Tamil joined tests simulate
worker completion. The workbench test uses synthetic API responses. These
results do not establish live model accuracy or deployment readiness.

Reproduce from the project Python environment with Docker available for the lab.

```powershell
python -m pytest -o addopts= -q apps/api/tests/test_phase13_capture_enrichment_payment.py apps/api/tests/test_phase13b_pending_items.py libs/trace_scoring/tests/test_scoring_and_properties.py apps/api/tests/test_phase14_ai_graph_scoring.py -k 'test_rs02_fallback or test_p14_classifier or test_p14_scoring or test_ws_c or test_rs01_rs02 or test_payment_mode or test_scoring_and_properties'
python scripts/b7_api_lab.py --payment-risk
Set-Location apps/web
node node_modules/typescript/bin/tsc --noEmit
node node_modules/vitest/vitest.mjs run --maxWorkers=2
```

Results were 33 selected Python tests passed, 7 disposable PostgreSQL/OPA API
tests passed and 43 web tests passed. TypeScript passed.

## P1 capture and intelligence

Working tree over `66de49f` on Windows with disposable Docker services.
The source-mounted worker lab uses a local synthetic origin, guarded proxy,
Keycloak, PostgreSQL, OPA, Temporal, JetStream and single-host Ceph RGW.
This is functional qualification with synthetic fixtures. Production image
and site capacity verification remain separate.

Run the registered batch from PowerShell using the project Python environment.

```powershell
$env:TRACE_PRODUCTION_IMAGES = '0'
$env:TRACE_LAB_CA = '1'
python scripts/registered_lab.py
```

One Chromium test passed in 2.9 minutes including startup. A single CSV
created 11 operations that reached review. Each signed capture passed the
verification and manifest APIs. The successful case followed a 302 from
`/sites/syn001-job` to a 200 at `/sites/syn001-job-info` with desktop and
mobile screenshots, DOM and HAR. All ten failure cases had a null risk
percentage, unavailable evidence for assessment and HTTP 409 on a draft attempt.

| Case | Observed code | Observed detail |
| --- | --- | --- |
| 01 | F01_UNAVAILABLE | page_unavailable |
| 02 | F02_LOGIN_REQUIRED | login_required |
| 03 | F02_LOGIN_REQUIRED | private_profile |
| 04 | F08_HTTP_4XX_FORBIDDEN | account_suspended |
| 05 | F08_HTTP_4XX_FORBIDDEN | access_denied |
| 06 | F06_CAPTCHA_BOT_PROTECTION | captcha_bot_protection |
| 07 | F07_GEO_BLOCKED | geo_blocked |
| 08 | F04_TIMEOUT | timeout |
| 09 | F03_DNS_NXDOMAIN | domain_expired |
| 10 | F03_DNS_NXDOMAIN | dns_failure |

Case 08 used a delayed local response. Case 10 injected a Playwright
name-resolution failure for one exact local fixture URL. The first unbounded
batch timed out on six collection requests. A serial upload experiment stopped
at the second upload. The passing batch used `TRACE_MAX_CONCURRENT_ACTIVITIES=1`
on the core worker to match one serial enclave consumer. The default remains
unchanged. Size this limit and retest throughput for each deployment.

- `python scripts/b7_api_lab.py --capture-intel` passed five tests with the
  unrelated payment matrix deselected. The failure classifier checks the ten
  codes and details in `eval/fixtures/syn001_manifest.yaml`. The DNS detail
  now matches `dns_failure` while the code remains `F03_DNS_NXDOMAIN`.
- Offline connectors exercise confirmed blacklisted, reported, suspected,
  not found and unknown. Database fixtures independently check the five
  status/source pairs in detail, CSV and parsed XLSX. Unknown has no source.
  These checks do not depend on external reputation feeds.
- A newer archive response with conflicting IP, ASN, registrar and TLS issuer
  retained the historical IP separately. Current DNS, MX, hosting, registration,
  domain age, TLS fields, sources and timestamp were checked in detail.
  Both exports retained the current IP and ASN. Graph checks cover missing,
  empty and populated history and denial outside the district.

## P1 joined intake and registry

Working tree over `66de49f` on Windows. The disposable Docker lab uses PostgreSQL,
OPA and synthetic complaints. No live collection or external model calls are needed.

- `python scripts/b7_api_lab.py --intake` passed 10 tests in 174.11 seconds.
  In `apps/api/tests/test_phase12_intake_attribution_registry.py` six API cases
  cover English, Tamil and mixed narratives with CSV and XLSX each going first.
  The initial import accepted two complaints, counted one duplicate and rejected
  row 4. Replaying in the other format accepted zero, counted three duplicates
  and rejected the same malformed row.
- Extraction checks compare source slices with extracted values. The API cases
  verify a persisted narrative payment span, masked victim mentions, absence of
  the victim email from the registry, and distinct complaint counts following
  attribution and correction. Attribution uses a deterministic synthetic model.
- The six registry states are seeded to exercise filtering. The shared email
  reaches previously reported through actual ingestion. The second district sees
  one linked complaint and cannot access the first district's private indicator.
  Statewide scope sees three distinct complaints. This checks visibility and
  counts, without asserting every lifecycle transition.
- `python scripts/b7_api_lab.py --intake-live` passed both Chromium cases
  with local Keycloak and the production web build. English started with CSV
  and Tamil with XLSX. Both downloaded rejection reports identified row 4 and
  the missing narrative without the victim email. The first batch queued four
  distinct operations matching two URLs and two domains. Replay queued none.
  This exercise ends at enqueue. Collector completion is a separate P1 gate.
- Earlier browser runs exposed incorrect test assumptions about permitted
  synthetic hosts, saved column mappings and URL/domain fan-out. The final
  fixtures use the existing allowed hosts and follow the API confirmation flag.
  TypeScript, Ruff and 43 Vitest regressions passed.

## B4 synthetic reconciliation

[Recorded drill output](b4_synthetic_reconciliation.json) covers the working tree
over `66de49f` on Windows with isolated Docker services, local volumes, synthetic
JWTs and real OPA. The first run stopped on an unwritable evidence volume.
The successful run initialized the new mount for the non-root API account.

- `python scripts/b4_recovery_drill.py --cadence-seconds 0.25` passed on
  `0012_review_snapshot`. Full and differential pgBackRest backups, archived
  WAL and an encrypted restic snapshot restored 20/20 acknowledged complaints
  while excluding the later change. RPO was 16.194 s against 900 s and RTO was
  34.801 s against 14,400 s. The restored database accepted a new write.
- A separate host implementation read the source and restored events in
  read-only transactions. Both original rows matched in count, chain tip and
  full-row SHA-256. After validation the chain held 11 events with the original
  prefix intact. The writer could not update, delete or truncate history.
  The application detected a rolled-back mutation on the disposable restore.
- Six role checks, authorized synthetic PII decryption, historical evidence
  signature, approval history and all six downloaded document digests passed.
- `python -m pytest -o addopts= -q tests/security/test_b4_contracts.py tests/security/test_b4_reconciliation.py`
  passed 18 tests including altered IDs, sequence changes, truncation and broken links.

The source anchor came from the same disposable exercise. Independent site
records, human review of the pilot discrepancy, off-host recovery and operator
sign-off remain outstanding. Earlier drill reports are retained separately.

## CA-03 evidence viewer and downloads

Working tree over `66de49f` on Windows. Run
`python scripts/b7_api_lab.py --evidence-live` with the project virtual environment.
All five Chromium cases in `apps/web/live/evidence.spec.ts` passed against the
production web build, local API, disposable PostgreSQL, Keycloak, OPA and a
temporary local evidence store. The lab signs synthetic desktop and mobile PNG
manifests with an ephemeral key. No third-party collection or site data is needed.

| Fixture | Manifest | Verification | Viewer and desktop download |
| --- | --- | --- | --- |
| Trusted | 200 | Valid | Rendered at 60 px natural width. Saved PNG matched the fixture SHA-256 and filename. Response used no-store and nosniff. |
| Missing desktop object | 409 | Invalid | No preview or download control. Direct read returned 409. |
| Quarantined screenshots | 200 | Valid bytes | Both screenshots withheld. Direct read returned 404. |
| Same-length damaged desktop object | 409 | Invalid | No preview or download control. Direct read returned 409. |
| Other district | 403 | 403 | Indicator returned 403. No preview or download control. Direct read returned 403. |

The quarantine case separates integrity from release permission. A valid signature
does not grant download access. Denied reads returned JSON errors without file bytes.
After a successful trusted download, Playwright injected a connection reset on
one subsequent read. The viewer cleared the cached preview and verification badge
and disabled the download button. TypeScript and all 43 Vitest checks passed.
These results cover local storage. Remote object storage and deployment sign-off
are separate checks.

## PA-01 and RV-01 legacy review replay

Tested the working tree over `66de49f` with synthetic records on Windows and
disposable Docker services. Apply migration `0012_review_snapshot` before
starting the updated API. Older rows retain their recorded decision, actor and
time. Their original selections cannot be reconstructed from current scores.
Duplicate detection covers new snapshots for the same assessment and reviewer,
including reordered flag and evidence lists. A record without a workflow may
still receive a distinct follow-up decision.

- `python scripts/b7_api_lab.py --out01` passed 15 tests with 7 warnings using disposable PostgreSQL and OPA.
  Phase 11 checks unresolved P08 in detail and CSV, rejected unsourced confirmation
  (422), duplicate submission (409), denied out-of-scope access (403), and hidden
  history for analysts. Phase 15 checks persisted review decisions and the
  latest flag choices and evidence reference.
- In `apps/web`, `node node_modules/typescript/bin/tsc --noEmit` passed and
  `node node_modules/vitest/vitest.mjs run --maxWorkers=2` passed 43 tests
  across 11 files, including bilingual history and the P08 source guard.
- `python scripts/b7_api_lab.py --dashboard-live` passed DS-01 in Chromium
  with local Keycloak. Both English and Tamil showed the confirmed decision
  and unavailable legacy details. The initial CF-01 configuration preview
  failed before publication. After adding an explicit preview response assertion,
  a fresh run passed both DS-01 and CF-01, including publish and rollback.
  The initial failure remains unexplained.
- The broader payment matrix, release image rebuild and site rollout remain separate.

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

## B4 offline comparison

Windows working tree over `66de49f`, isolated synthetic fixtures only. Run from the repository root with the virtual environment active.

```powershell
python -B -m pytest -o addopts= -q tests/security/test_b4_reconciliation.py tests/security/test_b4_contracts.py tests/security/test_registered_evidence.py
python -B -m scripts.b4_compare retained.jsonl restored.jsonl after.jsonl
```

The selected suites passed 37 tests in 6.62 seconds. The second line illustrates usage with separately provided exports. No site history was accessed. Use one UTF-8 JSON object per line from the same UTC, read-only query used by `scripts/b4_recovery_drill.py::audit_snapshot`, ordered by sequence number. Preserve every column. Keep raw exports outside Git and confirm the retained copy's independent provenance before comparing.

The first input is the separately retained history at the restore cutoff. The second is the recovered history before validation writes. The third follows a controlled audit append. The tool verifies each chain, matches every original row and tip, requires an exact initial restore and requires the final export to extend that prefix. A mismatch exits unsuccessfully. Successful output includes counts and hashes only, plus the comparison result. Separate files alone cannot establish independent custody, attribute the append to an operator, or substitute for reviewer and site-owner approval.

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

### B6 combined local run

Working tree over `66de49f` on Docker Desktop Linux/amd64. Local image IDs were `sha256:deb4aede8af389dc7809162b62b6206ebc7fc968576e7e3ad4573826cf01537f` (API) and `sha256:2f39ec63338843f66bde15b4b0078c8aff18e204dcebac6a22ea61cb6df1183d` (enclave). Both use cached dependencies with source overlays. Neither has release signatures.

With the same cached dependencies and active virtual environment, run from the repository root.

```powershell
docker build --network=none --pull=false --target enclave -t trace-worker-enclave:b6-local -f scripts/b6-candidate.Dockerfile .
docker build --network=none --pull=false --target api -t trace-api:b6-local -f scripts/b6-candidate.Dockerfile .
$env:B6_WAVES='5'
python -X utf8 -B scripts/b7_api_lab.py --b6-combined
python -X utf8 -B scripts/b6_soak.py --recovery
```

All three benchmark tests passed. The confirmed synthetic upload took 21.856 s, with 9,900 accepted, 50 rejected, 50 duplicates and zero added on replay. The corpus was loaded before timing HTTP reads. Separate internal Docker networks shared host resources during the 420-second Locust run and the five capture waves. The recovery lab also overlapped this run. The four worker control tests passed on retry in a fresh directory after Windows denied a sandbox file rename.

The recovery lab used one enclave signer. The slow synthetic page produced signed F04_TIMEOUT, then a new job succeeded. A bounded burst to the internal health endpoint reached the unchanged proxy limit and returned HTTP 429 with "Rate limit exceeded". The next signed browser result carried F08_HTTP_4XX_FORBIDDEN and `http_429`. After 61 seconds the same worker returned HTTP 200 with artifacts and a manifest hash. This reproduces a possible cause of the earlier unpaced F08. Its original status is unknown. These checks use fresh jobs and do not demonstrate automatic retry.

All 50 signed captures completed in 299.48 s across ten workers (2–8 jobs each). Capture p95 reached 22.514 s and maximum 22.793 s against the 90 s ceiling. Twenty users made 6,389 successful detail reads with zero failures. English had 3,195 reads at 155.69 ms p95 and Tamil had 3,194 at 152.60 ms p95. Both passed the 500 ms threshold. Maximum latency reached 2,105 ms. These measurements cover API language headers only. The capture driver finished during the HTTP run. A subsequent overlap assertion in the harness was linted but has not been rerun under load. Site acceptance remains open.

### B6 hackathon rehearsal

The repeat run on Docker Desktop used the same two local image digests and commands listed above. The new overlap assertion passed. All 19 release and worker controls and all three benchmark tests passed. The 10,000-row upload took 18.625 s with 9,900 accepted, 50 rejected, 50 duplicates and no additions on replay.

Ten workers completed all 50 signed captures in 296.06 s (3–8 per worker, p95 10.861 s, maximum 13.436 s). The 420-second run with 20 simulated analysts produced 3,184 English and 3,183 Tamil API reads with no failures. English p95 was 115.91 ms and Tamil p95 was 116.95 ms. These timings measure language headers on the detail API, excluding browser rendering. The separate recovery run passed both signed timeout and HTTP 429 cases with successful follow-up captures.

Present these as synthetic demo results. Worker signatures authenticate job results. Release image signatures remain unverified. Site acceptance requires a representative Linux runner and replacing the local candidate selections in `scripts/b7_api_lab.py` and `scripts/b6_soak.py` with verified final digest references before repeating the tests.

## B2 local multisite recovery

**Local read recovery passed. Site promotion remains open.** The [sanitized results](b2_synthetic_recovery.json) record an unattended run of `python -B scripts/b2_lab.py` over working tree base `66de49f`. Two disposable Ceph Squid 19.2.7 clusters used separate disk-backed Docker volumes, TLS and a private network on one host. The command exited 0. A previous 19.2.7 run stopped during cold startup before the recovery probe. Its cause remains unknown. Startup diagnostics now cover both restarts. This is a local replication and read-recovery test. It cannot establish site independence or production readiness.

| Check | Result |
| --- | --- |
| Source Object Lock | Versioning enabled. An upload without retention headers received at least the one-day COMPLIANCE default. |
| Legal hold vs retention | Deletion of an expired version was denied while held and succeeded after release. The original unheld version still denied deletion while retained and remained readable. |
| Native replication | Both versions of one key arrived with distinct IDs and SHA-256 digests. One was held for a two-day retention period, the other unheld with one-day retention. Elapsed time from writing the pair to observing both was 103.6 s in the final run. |
| Cold read recovery | Stopped the primary, restarted the standby from disk, and verified 2/2 original version URIs, bytes, hold states and deadlines. A cross-version digest failed as expected. |
| Default policy | Both endpoints passed the worker policy check after the read-only transition and restart. The standby passed again after a second restart with the source offline. |

The 19.2.3 negative control recovered both versions but failed both standby policy checks even with an extra 65 seconds before transition. Its bucket instance export omitted `obj_lock`. Compare `RGWBucketInfo::dump` and `decode_json` in [19.2.3](https://github.com/ceph/ceph/blob/v19.2.3/src/rgw/rgw_common.cc) and [19.2.7](https://github.com/ceph/ceph/blob/v19.2.7/src/rgw/rgw_common.cc). With 19.2.7 both metadata exports contained the same one-day COMPLIANCE rule. The lab configures only the source. Existing deployments need separate checks for previously synchronized buckets before any promotion.

The worker now checks versioning and the required minimum before startup. Hold changes require a confirmed retention deadline before submission. Deploying the worker changes requires rebuilding the application images and granting the worker read access to versioning and lock configuration. The persistent demo images were left unchanged.

Run `python -B -m pytest -o addopts= -q libs/trace_evidence/tests tests/security apps/worker-core/tests/test_b6_controls.py`. The final synthetic suite passed 115 tests in 45.38 s, including delayed and missing replica rules. Follow the [operator runbook](runbooks/phase10.md#b2-local-multisite-exercise) for the remaining evidence.

## B1 local release recheck

Working tree over `66de49f`. **Partial. Production promotion remains on hold.** This run used the packaged B6 local pair from the combined rehearsal. No live complaint, site registry, operator signing key or cluster was used.

| Check | Observed result |
| --- | --- |
| Strict runtime | `python -B scripts/b1_lab.py` exited 1 as expected because Docker Desktop has no runsc handler. |
| Local runtime | `python -B scripts/b1_lab.py --synthetic --demo-images` passed both Linux/amd64 runc isolation probes. The demo flag requires synthetic mode. |
| Ephemeral registry | Cosign 2.4.3 verified both manifests and rejected the unrelated key for each. Skopeo 1.18.0 exported the two OCI images. Synthetic signing omitted transparency-log publication. |
| Offline install verification | With container networking disabled, the archive signature, checksums, image inventory, digests and platforms passed. Wrong key, appended bytes, arm64 target and reuse of an existing destination were rejected. The original verified inventory remained intact. No images were installed at a site. |
| Linux deployment checks | WSL Ubuntu, Helm 3.17.3, OPA 17/17, 62 state and 63 district resources validated. OpenTofu fresh-cache init and validation passed. Offline Ansible lint had zero failures or warnings. Both local NATS message flows passed and three unauthorized publishes were denied. |
| Security regression | `python -B -m pytest -o addopts= -q tests/security` passed 76 tests in 36.72 s. Ruff and shell syntax checks passed. |

The synthetic registry digests were `sha256:aa7518a5854c46ae3faca0aabb450a37f4ceea585d6f4ab464a89bcfb2452079` for API and `sha256:3b4d20349998547126a75555e004b905bac6a30f694fe58d9f8ddc818eab1070` for enclave. These are converted OCI digests. Temporary keys and registry resources were discarded. This record is an unsigned summary.

The first deployment check detected a stale chart copy of the notice override policy. The proxy copy also lacked destination checks. Both were synchronized with the reviewed source paths. The renderer now checks the actual policy, proxy, NATS and Keycloak ConfigMaps for missing, additional or changed entries. Both profiles passed on rerun. The release builder invokes these checks before bundling.

The unpacked Linux amd64 AWS 5.100.0 provider matched `h1:zef23ac/YWw9O2FepFWRs+my9iWWUkniL4dT4LnCKjU=` under lock SHA-256 `1feac5eca0d6eb17e78880673e47954dd6ee3210e1a0ef5c761ac9342b0f346d`. A different cached ZIP failed the lock check and was excluded. No lock pin was changed. OpenTofu reported an unauthenticated local installation. Hash agreement and cached tool checks do not establish independent provenance. The WSL host did not demonstrate a physical air gap.

Use `bash scripts/validate_mirror.sh "$PROVIDER_MIRROR"` and `python3 scripts/test_broker_acl.py` on the prepared Linux runner. The protected workflow now requires the mirror directory and builds its own filesystem-only configuration. It records provider metadata and tool hashes without host paths. The local checks did not run the protected CI workflow, server-side dry-runs, full clean release build or independent signing. These still need the approved runner, tool inventory, model pins, keys and two site contexts.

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
> - **District/State Production Go-Live**: **NO-GO (HOLD)** until target-site Linux `runsc` enclave isolation (`B1`), Ceph RGW Object Lock (`B2`), hashed local GPU model archives (`B3`), independent pilot audit reconciliation & state DR drill (`B4`), multi-node HA failover (`B5`), bare-metal Locust `p95 < 500ms` soak (`B6`), and live Keycloak+Temporal+NATS+Playwright UI qualification without `scripts/b76_worker.py` (`B7.6`) are completed and signed off by site owners.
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
| **B4** | district | **Partial** | Disposable drill `PASS` (`RPO=6.228s <= 900s`, `RTO=23.96s <= 14400s`, `3/3` SHA-256, `pgcrypto` decrypt, `D-F05` 31-row copy repaired `valid=true`, `trace_audit_writer` UPDATE denied). Preserve the original history for independent review.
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
4. **B4 (Pilot reconciliation and state recovery)** requires independent review of preserved source records against separately retained evidence, documentation of any discrepancies and a signed target-site restore exercise.
5. **B5 (State HA)**: Execute multi-node failover tests across PostgreSQL, Temporal, NATS JetStream, Valkey, Keycloak, and OpenBao on independent failure domains.
6. **B6 (Bare-Metal Load)**: Run `tests/load/locustfile.py` against bare-metal Linux (confirm `GET /v1/indicators/{id}` `p95 < 500 ms`; optimize whitelist YAML caching if still elevated) and 10-worker enclave capture soak.
7. **B7.6 (Live Multi-Container UI)**: Execute `apps/web/live/b76.spec.ts` against live Keycloak + Temporal + NATS + production `worker-core` & `worker-enclave` (removing `scripts/b76_worker.py` shortcut).
