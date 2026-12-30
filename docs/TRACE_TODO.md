# TRACE release TODO

Use [Part 2](../TRACE_HACKATHON_REQUIREMENTS.md) for requirements and Part 1 for fixtures. Check an acceptance item only after the named test passes on the intended path. Attach the revision, environment and sanitized result to the [qualification report](TRACE_RELEASE_QUALIFICATION.md). Use disposable synthetic data throughout.

## P0 — Safety and integrity

- [x] Require a source for affirmative gateway findings in the Section C projection. Preserve legacy P08 records and display unresolved authorization for review.
- [x] Recheck notice recommendations against verification, evidence trust, freshness and workflow blockers in detail and exports.
- [ ] PA-01, RV-01, NO-02 — Replay legacy findings and a material change after confirmation. Prove stale material creates zero new documents.
- [ ] CA-03 — Verify trusted, missing, quarantined, damaged and cross-district evidence through the viewer and download routes.
- [ ] IN-02, CA-02, CF-01 — Check synthetic privacy markers against local browser, proxy, enrichment and inference logs. Require zero sensitive submissions.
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
- [ ] OUT-01 — Compare all 24 fields for exact SYN-001 before and after review, unavailable and stale. Check database, API, both UI languages, CSV and parsed XLSX. Preserve original URL and distinguish human fraud review from website type.
- [ ] NO-01/02 — Prove zero artifacts before verification and valid bilingual DOCX/PDF after eligible review. Check independent approval and zero delivery.
- [ ] MO-01/02 — Define coverage for pending and deferred domains. Advance a controlled clock through all 11 changes, restart and replay. Require one alert per significant change, none for noise, and matching filtered exports.

## P2 — Application acceptance

- [ ] DS-01, CF-01 — Verify dashboard totals, G1/G3, empty and failure states, dynamic configuration, denial and rollback in English and Tamil.
- [ ] GR-02 — Validate persisted edge provenance, commodity-host suppression and scoped hypothesis decisions in the browser.
- [x] E2E-01/02 worker and browser integration — Playwright passed one combined scenario in 3.7 minutes using Keycloak, OPA, Temporal, NATS and the registered core and enclave workers.
  - Both rows in one CSV upload reached review. The unavailable capture returned F01_UNAVAILABLE with no risk percentage. Pending notices returned 409 with zero action and document rows. Tamil supervisor review of the successful capture completed the workflow and the English draft response listed DOCX and PDF.
  - The scheduler produced one matching payment alert linking two captures. The browser displayed both values and retained the change on reload. Reassessment was pending or a new capture awaited review.
  - Run `.venv\Scripts\python.exe -X utf8 -B scripts/registered_lab.py` from the repository root with Docker running, cached service images, web dependencies, Playwright Chromium and port 4187 free.
  - Use disposable PostgreSQL, a test realm, a synthetic range with fixed DNS enrichment and single-node Ceph RGW. The browser uploads two rows. The only scenario controls after intake are the range payment change and advancing the monitor due time.
  - Keep the complete release check open until graph provenance, OUT-01, bilingual draft parsing and sanitized release evidence are recorded. This lab does not certify production images or site infrastructure.
- [ ] B6 — Measure the 10,000-row workload and ten-worker soak on representative Linux. Require indicator detail p95 below 500 ms in both languages.

## P3 — Site acceptance

- [ ] B1 — Verify isolated Linux runtime, signed release images and offline supply-chain checks.
- [ ] B2 — Verify target object lock, retention, legal hold, replication and recovery using synthetic evidence.
- [ ] B3 — Pin approved local model hashes and evaluate actual multilingual inference with external egress disabled.
- [ ] B4/B5 — Demonstrate RPO ≤900 s, RTO ≤14,400 s and multi-node failover across all six planned services.
- [ ] B7 — Record independent browser acceptance and close applicable [site gates](phase10_runs.csv) with reviewer evidence.
