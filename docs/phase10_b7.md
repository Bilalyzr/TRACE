# B7.1 and B7.2 acceptance

For complaint lookup and workflow tracking see [B7.3 validation](phase10_b73.md).

Run from the repository root with the project environment active. The working tree is based on 6686879. Recheck the final release revision separately.

## Reproduction

1. In apps/web run `npm ci`, `npm run lint`, `npm run typecheck`, `npx vitest run`, `npm run build` and `npx playwright test --workers=1`. Install the locked Playwright Chromium browser first. The demo uses a fresh server on 4173. Only set TRACE_REUSE_DEV=1 locally after verifying the demo server on 5173.
2. From the root run `python -m pytest -o addopts= -q apps/api/tests/test_b7_fields.py` and `python scripts/b7_api_lab.py`. Preload pgvector/pgvector:pg16, openpolicyagent/opa:1.0.0 and the repository trace-api:latest image with LibreOffice and Tamil fonts. The runner uses a disposable database, applies all migrations and mounts current API sources and tests read-only. The JWT test uses a test signing key and actual OPA decisions.
3. Run `python scripts/b7_api_lab.py --live` with quay.io/keycloak/keycloak:26.0, nats:2.10-alpine, temporalio/auto-setup:1.25.2 and trace-scam-range:latest also present. Reserve port 4187. The separate Playwright configuration builds production assets with mock mode off. It fails on missing services or visible demo personas. The runner uses fresh local evidence storage, two synthetic districts, six temporary MFA accounts, private browser contexts and loopback ports. Keep logs and test output local. Do not commit browser profiles, passwords, OTP seeds or authentication state.
4. For site acceptance repeat on isolated district and state installations with approved images, verified TLS and retained evidence storage. Verify provisioning, trusted signed captures and account permissions. The local browser scenario exercises two officers. Temporal, NATS and Scam Range are checked for readiness. The seeded case does not exercise a new collection through those services.

## Upgrade and contract

Apply migration 0006_notice_snapshot before deploying the API and UI together. Existing realms must give trace-web access tokens the trace-api audience and map unit, district and realm roles. Use the configured callback origin for both redirect and popup. Preserve mandatory MFA. The local realm is disposable.

* GET /v1/indicators/{id} returns the assessment UUID as the revision, the current confirmation, conflict, applicable override and blockers. An override lasts 24 hours and applies to one verification. Reverification requires a fresh decision.
* POST /v1/actions/{indicator_id}/preflight uses the same resolver as drafting. It returns 20 statuses without field contents. Resolve the addressee directory before deployment. Dummy addresses are rejected.
* POST /v1/assessments/{assessment_id}/whitelist-override accepts verification_id and reason in JSON. Use a distinct supervisor. A whitelist exception for drafting does not change export rules.
* GET /v1/notices/pending accepts offset and limit. GET /v1/notices/{action_id} reloads the immutable version and approved document hashes. Recreate legacy drafts without a version. Retain historical records.
* POST /v1/actions/{action_id}/approve requires version and final_remarks. Decision reasons are trimmed and must contain 5 to 1000 characters. Approval finalizes the exact reviewed bytes. The original draft document labels remain in the files. Use the action status and immutable decision as the approval record. No notice is transmitted.

On a conflict reload the record and review the current verification and saved documents. Never automatically resubmit a decision. Do not roll back by dropping a populated snapshot table.

## Local results

Working tree based on 6686879, Chromium 161.0.8219.4, Keycloak 26.0.8. Each final command exited 0 with zero test skips.

| Check | Result |
| --- | --- |
| npm ci, lint, typecheck, production build | Passed. Vite reported chunks above 500 kB. |
| Vitest | 19 passed |
| Chromium demo | 10 passed in English and Tamil workflows and navigation tests |
| Chromium live | 1 passed in 51.3 seconds of test execution |
| Appendix B | 80 passed across 20 mandatory fields |
| API integration and authentication | 4 passed with 2 warnings |
| Ruff and mypy | Passed on changed Python files and the 152-file application type check |

The live supervisor created the draft but could not approve their own verification. A separate legal reviewer performed fresh OTP authentication, approved and reloaded the same version. The API tests covered direct self-approval, missing, stale and future auth_time, cross-district access, changed assessment and version, expired and duplicate overrides and simultaneous approvals. The race returned one success and one conflict. English and Tamil PDF checks used LibreOffice in the API image. No notices were sent.
