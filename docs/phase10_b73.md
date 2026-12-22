# B7.3 complaint lookup and workflow tracking

## Deployment

Apply Alembic revision `0007_workflow_events` before updating the API and core worker. Grant the application and worker roles the necessary event insert, sequence and read privileges when using separate database roles. Roll back dependent binaries before removing the migration. Dropping the event table discards history. Existing operations retain their current state and creation date. Earlier transitions cannot be reconstructed.

## Operator checks

* On Lookup or in the command palette, search an exact complaint reference, NCRP number or opaque complaint UUID. The client posts the reference in JSON to `/v1/complaints/search`. The response includes up to 50 authorized matches with up to 100 linked, non-victim indicators per match. Missing and inaccessible records look identical. The existing supervisor reveal requires complaint decryption permission and writes an audit record without the plaintext. The UI masks the value again after 30 seconds.
* Run an approved URL or domain lookup or choose Reassess in Monitoring. Save the page URL if a reload is needed. Only the opaque job ID is used to resume tracking. The client polls `GET /v1/operations/{job_id}` every three seconds while active. Review is an intermediate state. Completed, failed and blocked are terminal. A queued response does not imply dispatch or completion.
* Database triggers persist transitions and enclave request outcomes. Temporal activities record attempts separately so retry events survive failed transactions. The event sequence orders observations. The status response excludes payloads, evidence paths and raw exception messages.

## Local validation

Run from the repository root with the [B7 prerequisites](phase10_b7.md). Use disposable test data only.

| Command | Coverage |
| --- | --- |
| `python scripts/b7_api_lab.py` | PostgreSQL migrations, OPA, scoped searches, masked results, denied reveals, authorized disclosure audit, queued status and cross-district denial |
| `python scripts/b7_api_lab.py --workflow` | Real Temporal, NATS and PostgreSQL with synthetic signed enclave responses. Four reviews survived worker restart. One scheduled change generated an alert. Tampered evidence and a missing result each exhausted retries and produced failed jobs. The authorized status API reported all seven histories. |
| `python scripts/b7_api_lab.py --live` | Production web build, Keycloak MFA, exact search, absence and district isolation, palette navigation, browser privacy checks, queued job reload and the two-officer approval regression |

The live browser and worker recovery checks use separate isolated environments. The browser intentionally has no dispatcher, so the queue assertion is deterministic. The worker drill uses synthetic responses and does not access real targets. Repeat the joined workflow with approved infrastructure and evidence storage during site acceptance.

Local results on the working tree based on 6686879 were 4 API tests, 22 Vitest tests, 10 demo Chromium tests and 1 live Chromium test passed with no skips. The worker drill exited successfully. ESLint, TypeScript, production build, Ruff and mypy passed. Vite reported large chunks.
