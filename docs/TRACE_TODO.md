# TRACE release TODO

Use [Part 2](../TRACE_HACKATHON_REQUIREMENTS.md) for requirements and Part 1 for fixtures. Check an acceptance item only after the named test passes on the intended path. Attach the revision, environment and sanitized result to the [qualification report](TRACE_RELEASE_QUALIFICATION.md). Use disposable synthetic data throughout.

## P0 — Safety and integrity

- [x] Require a source for affirmative gateway findings in the Section C projection. Preserve legacy P08 records and display unresolved authorization for review.
- [x] Recheck notice recommendations against verification, evidence trust, freshness and workflow blockers in detail and exports.
- [x] PA-01, RV-01 — Verified legacy P08 handling, duplicate rejection, scoped review replay and bilingual display of older decisions. See [synthetic results](TRACE_RELEASE_QUALIFICATION.md#pa-01-and-rv-01-legacy-review-replay).
- [x] NO-02 — Material change after confirmation returned 403 with unchanged action and document counts.
- [x] CA-03 — Verified trusted, missing, quarantined, damaged and cross-district evidence through Chromium and the manifest, verification and download APIs. See [synthetic evidence results](TRACE_RELEASE_QUALIFICATION.md#ca-03-evidence-viewer-and-downloads).
- [x] IN-02, CA-02, CF-01 — Four private markers absent from browser, guarded proxy, origin, signed enrichment and local inference logs. [Synthetic qualification](TRACE_RELEASE_QUALIFICATION.md#connector-and-privacy-qualification) includes positive controls and encoded marker checks.
- [x] B4 synthetic drill — Independently reconciled the original audit rows before and after recovery and append. Recovered 20/20 acknowledgements and verified six document hashes. See [recovery evidence](TRACE_RELEASE_QUALIFICATION.md#b4-synthetic-reconciliation).
- [ ] B4 operational sign-off — Preserve original pilot history, reconcile against independently retained records, and obtain reviewer and site-owner sign-off on the target-site restore.
  - [x] [Offline comparison](TRACE_RELEASE_QUALIFICATION.md#b4-offline-comparison) — streamed separate synthetic retained, restored and post-append exports. Verified original rows, chain tip, digest and append. Independent custody and site approval remain open.

## P1 — Joined workflow

- [x] Return the source NCRP ID across detail, exports and drafts, with a fallback for older records lacking that ID.
- [x] Exercise the joined API fixture in English and Tamil with anonymous transfer false, P02 triggered, 50% raw and 60% weighted. Compare CSV and parsed XLSX rows.
- [x] Run API notice denial, document parsing and independent approval checks on disposable PostgreSQL, OPA and LibreOffice. The fixture simulates worker completion.
- [x] Run database-backed scheduling, restart and export tests plus the eleven independent monitoring comparisons.
- [x] UP-01/02, IN-01/02, GR-01 — Verified CSV and XLSX in both orders, two accepted complaints, one duplicate, one rejection, multilingual spans, victim exclusion, six registry filters and district scope. [API and browser evidence](TRACE_RELEASE_QUALIFICATION.md#p1-joined-intake-and-registry)
- [x] CA-01/02, EN-01, TI-01 — Registered batch passed ten typed failures and one redirect with eleven verified signed captures. Verified five intelligence states and current versus historical data. [Lab results and concurrency setting](TRACE_RELEASE_QUALIFICATION.md#p1-capture-and-intelligence)
- [x] PA-01/02, RS-01/02 — Verified 14 payment families, P01–P16 positive/control pairs, 11 payment fields, 50% raw, 60% weighted, High, unavailable evidence and version replay. [Synthetic qualification](TRACE_RELEASE_QUALIFICATION.md#p1-payment-and-risk-scoring)
- [x] Keep missing website type and export category empty. Display insufficient evidence for missing weighted inputs while preserving a valid zero.
- [x] OUT-01 — Checked all 24 fields for SYN-001 pending, confirmed and stale, plus a separate unavailable case. Verified stored inputs, API, CSV and parsed XLSX, with English and Tamil Chromium checks against the same fixtures. Migration 0011 preserves submitted URLs. Human fraud review is separate from website type. See [results and commands](TRACE_RELEASE_QUALIFICATION.md#out-01-supplemental-validation).
- [x] NO-01/02 — Blocked requests left action, document and evidence file counts unchanged. Parsed English and Tamil DOCX/PDF drafts, verified hashes and annex, denied corrupt files and self-approval, and confirmed independent approval without external delivery. See [validation](TRACE_RELEASE_QUALIFICATION.md#notice-validation).
- [x] MO-01/02 — Validated pending and deferred monitoring, all 11 synthetic changes, scheduler restart and replay, separate outage and recovery, noise suppression, alert persistence and matching filtered CSV/XLSX. The registered-worker browser flow also passed for payment rotation. See [validation and scope](TRACE_RELEASE_QUALIFICATION.md#monitoring-validation).

## P2 — Application acceptance

- [x] DS-01, CF-01 — Synthetic dashboard and configuration workflows passed. See [qualification results](TRACE_RELEASE_QUALIFICATION.md#dashboard-and-dynamic-configuration) for bilingual browser checks, G1/G3, denial, rollback and historical score isolation. Cross-service privacy remains tracked separately.
- [x] CF-01 release image — Rebuilt local qualification image with ten connector registrations. Verified API publish and rollback through a shared volume and read-only enclave process without a metadata mount. [Evidence and deployment limits](TRACE_RELEASE_QUALIFICATION.md#connector-and-privacy-qualification).
- [x] GR-02 — Verified all 13 persisted relationship types, source and endpoint evidence, commodity-host suppression, historical availability, approval and rejection after reload, and district boundaries. See [graph validation](TRACE_RELEASE_QUALIFICATION.md#graph-validation).
- [x] Production API and enclave candidate builds — [Two packaged-service browser tests passed](TRACE_RELEASE_QUALIFICATION.md#packaged-api-and-enclave-candidates) in 2.8 minutes. No application source or SDK mounts. The API published, disabled and restored the internal connector setting on the enclave's read-only volume.
- [x] E2E-01/02 worker and browser integration — Playwright passed the combined scenario using Keycloak, OPA, Temporal, NATS and the registered core and enclave workers.
  - All three rows in one CSV upload reached review. The unavailable capture returned F01_UNAVAILABLE with no risk percentage. Pending notices returned 409 with zero action and document rows. Tamil supervisor review preserved the original assessment and capture. Both English draft downloads matched their recorded hashes.
  - The scheduler produced one matching payment alert linking two captures. The browser displayed both values and retained the change on reload. Reassessment was pending or a new capture awaited review.
  - Use the [joined lab commands](TRACE_RELEASE_QUALIFICATION.md#joined-graph-and-release-evidence) with the B6 candidate, cached service images, web dependencies, Playwright Chromium and port 4187 free. Without the production flag the lab uses development mounts.
  - [x] Joined graph provenance and [sanitized release evidence](registered_release_evidence.json) — matched the worker-generated shared payment edge across PostgreSQL, API and UI. Verified both original manifests and the replacement manifest. The stale edge disappeared from storage and the API after rotation.
- [ ] B6 — Measure the 10,000-row workload and ten-worker soak on representative Linux. Require indicator detail p95 below 500 ms in both languages.
  - [x] [Local synthetic qualification](TRACE_RELEASE_QUALIFICATION.md#b6-synthetic-performance-qualification) — 10,000 rows in 50.972 s on the final run. Verified 9,900 accepted, 50 rejected, 50 duplicates and idempotent replay.
  - [x] Ten distinct JetStream workers completed 50 signed captures in five paced waves. Capture p95 was 11.946 s, maximum 15.060 s.
  - [x] Four pooled API processes, 20 Locust users and 858 successful reads. English p95 was 157.25 ms and Tamil p95 was 152.54 ms. Both localized browser workflows passed.
  - [x] Local combined load — 50/50 signed captures across ten workers in 299.48 s, 6,389 successful detail reads and zero errors. English/Tamil p95 was 155.69/152.60 ms.
  - [x] [Local recovery](TRACE_RELEASE_QUALIFICATION.md#b6-combined-local-run) — verified signed F04 timeout and F08 HTTP 429 results, each followed by a successful capture on the same worker. The original unpaced 4xx status remains unknown.
  - [x] [Hackathon rehearsal](TRACE_RELEASE_QUALIFICATION.md#b6-hackathon-rehearsal) — local synthetic rerun passed the overlap check, 10,000-row upload in 18.625 s, 50/50 signed captures, 6,367 successful reads and both recovery cases. English/Tamil API p95 was 115.91/116.95 ms.
  - [ ] Repeat combined sustained load and recovery on representative Linux with final signed images. Record exact statuses and guard events for any unpaced failures before site acceptance.
    - Blocked pending an authorized Linux runner, final digest-pinned API and enclave images and trusted signature verification inputs. The local commands select unsigned candidate tags.

## P3 — Site acceptance

Build order before rehearsal: complete the local B4 recovery controls, B1 release inputs, B2 storage checks and B3 inference checks. Then exercise B4/B5 recovery and B6 load against the signed deployment. Close B7 with independent browser evidence and a clean regression run. The [site register](phase10_runs.csv) currently lists eight open and five partial profile results. Local demo results do not change those statuses.

- [ ] B1 — Verify isolated Linux runtime, signed release images and offline supply-chain checks.
  - [x] [Synthetic B1 qualification](TRACE_RELEASE_QUALIFICATION.md#b1-synthetic-linux-qualification) — both packaged candidates passed non-root runc isolation probes. Both exported OCI manifests passed Cosign verification and rejected a wrong key.
  - [x] Offline fixture — verified the signed two-image bundle with networking disabled. Wrong-key and modified archives were rejected before extraction. All 15 release-control tests passed.
  - [x] [B1 local release recheck](TRACE_RELEASE_QUALIFICATION.md#b1-local-release-recheck) — verified the B6 image pair, wrong-platform rejection and destination preservation. Fixed Helm authorization and proxy drift. Both local profiles, 17 OPA tests, broker ACL checks and 76 security tests passed.
  - [x] Provider mirror preflight — the unpacked AWS 5.100.0 provider matched the committed lock before and after fresh-cache validation. The separate packed archive failed its checksum and was excluded.
  - [ ] Replace or independently revalidate the rejected archive before any packed-mirror use. Keep the approved lock unchanged. The unpacked mirror still requires independent source approval.
  - [ ] Re-run `scripts/b1_lab.py` without `--synthetic` on a Linux host with approved runsc. The local daemon lacks that handler and strict mode correctly blocked.
  - [ ] Collect approved tool and provider mirror evidence, run the district and state acceptance workflow, and verify the full clean release with independently managed keys. Lab signatures are ephemeral.
- [ ] B2 — Verify target object lock, retention, legal hold, replication and recovery using synthetic evidence.
  - [x] [Local two-zone drill](TRACE_RELEASE_QUALIFICATION.md#b2-local-multisite-recovery) — verified source default retention, expiry and legal hold independently. Recovered both original versions with the primary offline after a disk-backed standby restart. Verified hashes, hold states, deadlines and rejection of a mismatched digest.
  - [x] Worker startup and read-only preflight reject disabled versioning or insufficient default compliance retention. 115 automated tests passed.
  - [x] Standby retention persisted on digest-pinned Ceph 19.2.7. The [drill](runbooks/phase10.md#b2-local-multisite-exercise) exited 0. Both endpoints passed policy checks after transition. The read-only standby retained its default and recovered 2/2 versions after a cold restart with the source offline. See [results](b2_synthetic_recovery.json).
  - [ ] Investigate intermittent lab startup if it recurs. One earlier cold start exited before the probe. Restart diagnostics now capture gateway logs. Require repeated cold starts before site promotion.
  - [ ] Validate approved retention and recovery on independent district and state infrastructure with reviewer evidence.
- [ ] B3 — Pin approved local model hashes and evaluate actual multilingual inference with external egress disabled.
  - [x] Require reviewed metadata and archive digests. Reject unapproved model selection, mismatched response identity and nonlocal worker endpoints. Removed unverified BGE and GLiNER pins.
  - [x] [Local B3 validation](phase10_b1_b3.md#b3-local-inference-validation) — five reproducible synthetic archives, three Helm profiles, English/Tamil/Hindi guided JSON, vision and retrieval contract tests. Python 134 passed and web 43 passed.
  - [ ] Obtain independent approvals and exact tar digests for all five models. Run both Qwen profiles, vision, BGE and GLiNER on reviewed weights. Capture denied-egress evidence and complete the signed disconnected install and rollback exercise. Production remains blocked.
- [ ] B4/B5 — Demonstrate RPO ≤900 s, RTO ≤14,400 s and multi-node failover across all six planned services.
- [ ] B7 — Record independent browser acceptance and close applicable [site gates](phase10_runs.csv) with reviewer evidence.
