# TRACE release TODO

Use [Part 2](../TRACE_HACKATHON_REQUIREMENTS.md) for requirements and Part 1 for fixtures. Check an acceptance item only after the named test passes on the intended path. Attach the revision, environment and sanitized result to the [qualification report](TRACE_RELEASE_QUALIFICATION.md). Use disposable synthetic data throughout.

## P0 — Safety and integrity

- [x] Require a source for affirmative gateway findings in the Section C projection. Preserve legacy P08 records and display unresolved authorization for review.
- [x] Recheck notice recommendations against verification, evidence trust, freshness and workflow blockers in detail and exports.
- [ ] PA-01, RV-01 — Complete legacy finding and review replay coverage.
- [x] NO-02 — Material change after confirmation returned 403 with unchanged action and document counts.
- [ ] CA-03 — Verify trusted, missing, quarantined, damaged and cross-district evidence through the viewer and download routes.
- [x] IN-02, CA-02, CF-01 — Four private markers absent from browser, guarded proxy, origin, signed enrichment and local inference logs. [Synthetic qualification](TRACE_RELEASE_QUALIFICATION.md#connector-and-privacy-qualification) includes positive controls and encoded marker checks.
- [ ] B4 — Obtain independent audit-chain reconciliation and recovery evidence. Preserve original history and distinguish the disposable drill from operational sign-off.

## P1 — Joined workflow

- [x] Return the source NCRP ID across detail, exports and drafts, with a fallback for older records lacking that ID.
- [x] Exercise the joined API fixture in English and Tamil with anonymous transfer false, P02 triggered, 50% raw and 60% weighted. Compare CSV and parsed XLSX rows.
- [x] Run API notice denial, document parsing and independent approval checks on disposable PostgreSQL, OPA and LibreOffice. The fixture simulates worker completion.
- [x] Run database-backed scheduling, restart and export tests plus the eleven independent monitoring comparisons.
- [ ] UP-01/02, IN-01/02, GR-01 — Import both formats with two complaints, a duplicate and a rejected row. Verify multilingual spans, victim exclusion, six registry states and scope.
- [ ] CA-01/02, EN-01, TI-01 — Run the registered collector on the local range. Check ten failures, redirects, signed artifacts, five intelligence states and fresh versus historical values.
- [ ] PA-01/02, RS-01/02 — Run all mode families, 16 positive/control pairs and 11 payment fields. Require 50% raw, 60% weighted, High and an unavailable control.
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
  - [ ] Repeat on representative Linux with the final signed image under combined sustained load. Investigate the unpaced HTTP 4xx outcome and verify timeout recovery before site acceptance.

## P3 — Site acceptance

- [ ] B1 — Verify isolated Linux runtime, signed release images and offline supply-chain checks.
  - [x] [Synthetic B1 qualification](TRACE_RELEASE_QUALIFICATION.md#b1-synthetic-linux-qualification) — both packaged candidates passed non-root runc isolation probes. Both exported OCI manifests passed Cosign verification and rejected a wrong key.
  - [x] Offline fixture — verified the signed two-image bundle with networking disabled. Wrong-key and modified archives were rejected before extraction. All 15 release-control tests passed.
  - [ ] Re-run `scripts/b1_lab.py` without `--synthetic` on a Linux host with approved runsc. The local daemon lacks that handler and strict mode correctly blocked.
  - [ ] Collect approved tool and provider mirror evidence, run the district and state acceptance workflow, and verify the full clean release with independently managed keys. Lab signatures are ephemeral.
- [ ] B2 — Verify target object lock, retention, legal hold, replication and recovery using synthetic evidence.
- [ ] B3 — Pin approved local model hashes and evaluate actual multilingual inference with external egress disabled.
- [ ] B4/B5 — Demonstrate RPO ≤900 s, RTO ≤14,400 s and multi-node failover across all six planned services.
- [ ] B7 — Record independent browser acceptance and close applicable [site gates](phase10_runs.csv) with reviewer evidence.
