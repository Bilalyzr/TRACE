# TRACE — Persistent Phase Execution Rules

1. **8-Step Module Cycle (Mandatory on Every Sub-Module):**
   `Review Requirements -> Audit Existing Code -> Identify Gaps -> Implement Changes -> Unit Tests -> Integration Tests -> Regression Tests (Sec 7 Matrix) -> Document in docs/TRACE_COMPLETION_TRACKER.md & Commit`.
2. **Preserve Working Code:** Start from baseline `main @ 950dc1c`. Keep all 59+ passing isolated tests green. Never skip tests, weaken assertions, or mock production paths in acceptance suites.
3. **Zero-Tolerance Safeguards (D01–D11):**
   - Never submit credentials, payment details, or sensitive PII to websites; block all `POST`/`PUT`/`PATCH`/body requests & form submits at BOTH Playwright and `mitmproxy`.
   - Victim PII stays encrypted (`pgcrypto`), role-gated, excluded from `indicator`, and NEVER sent to the Collection Enclave.
   - AI outputs are decision-support only; human verification is mandatory before final classification or notice drafts; four-eyes (`approver != verifier`) + fresh `auth_time` (no `iat` fallback); zero external transmission or autonomous enforcement.
4. **Authoritative Acceptance Oracle (`SYN-001`, Frozen Clock `2027-01-01T10:00:00Z`):**
   - `C01` Complaint ID: `SYN-001` | `C02` URL: `http://trace-fixture.test/job` | `C03` Final URL: `http://trace-fixture.test/job-info` | `C04` Domain: `trace-fixture.test`
   - `C05` Website Type: `Job/recruitment site` (AI) | `C06` Fraud Type: `Suspected fake job/recruitment` (AI)
   - `C07` Blacklist Status: `No` (on successful no-match; `Unknown` if feed unavailable) | `C08` Blacklist Source: `Fixture intelligence feed`
   - `C09` Domain Age: `30 days` | `C10` Hosting/IP: `Fixture Host / 192.0.2.10` | `C11` Payment Mode: `UPI` | `C12` Gateway: `Not identified` (never implies unauthorized)
   - `C13` Anonymous Transfer: `No` (explicit evidence) | `C14` Suspicious Payment: `Yes` ONLY on planted flag (ordinary UPI = `No`, missing = `Unknown`)
   - `C15`/`C16`: Exact seeded payment & website flag IDs + counts from `eval/fixtures/syn001_manifest.yaml`
   - `C17` Red-Flag %: Raw `1/2 = 50%`, Weighted `3/5 = 60%` (`no evidence -> Unavailable`, never `0%`) | `C18` Risk Level: `High` (`50–74`)
   - `C19` AI Confidence: `0.80` (mock classifier, separate from `60%` risk & `0.75` fallback)
   - `C20` Evidence Available: `Yes` (verified eligible) / `No` (unavailable/unverified) | `C21` Verification: `Pending -> Confirmed` | `C22` Remarks: `Synthetic evidence reviewed`
   - `C23` Action Recommended: `Verify -> Notice` (only when eligible) | `C24` Date/Time: `2027-01-01T10:00:00Z`
5. **Ambiguity Protocol:** Never silently alter behavior. Log ambiguities and assumptions in `docs/TRACE_ASSUMPTIONS_LOG.md`.