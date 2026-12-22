# B7.5 evidence discovery, verification and annex

## Deployment

Deploy the updated API, web build and core worker together. No additional database migration is required beyond the B7.4 release. Configure `TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX` on the API with the approved enclave public keys, including keys needed to verify retained captures. Keep the approved historical keys available until records expire.

The indicator timeline includes capture UUIDs, available desktop/mobile profiles and opaque artifact references. The authenticated manifest index at `GET /v1/evidence/{capture_id}/manifest` checks capture and job identity, signer trust, artifact metadata and hashes. The response includes the manifest digest, capture time, artifact types, sizes, digests and safe flag and QR/OCR references. QR/OCR references describe recorded analysis without decoded text or payment identifiers. Older captures may lack those references.

The evidence workbench selects captures and screenshots by profile and opens a citation from the flag list. It validates the response media type, PNG signature and SHA-256 before preview. Object URLs are revoked on profile or capture changes and unmount. Only clean, individually verified artifacts may be downloaded. Raw manifests contain internal storage references and are available through the safe index instead.

Notice drafts include a content-addressed JSON evidence annex containing the capture manifest digest and artifact entries, document digests, assessment ID, action ID and exact notice version. The annex is one of the immutable documents in the saved snapshot. Approval rechecks the signed capture and compares the annex and reviewed document set. Recreate drafts created before this change before approving them. Previously approved records retain their historic downloads. Unsigned or untrusted captures require a new verified capture before notice generation.

## Validation

Run from the repository root with the project virtual environment and the isolated B7 lab prerequisites.

- `python scripts/b7_api_lab.py --evidence` runs scoped timeline, trusted manifest, byte and signature tamper, quarantine, custody, notice approval and annex tests with PostgreSQL and OPA.
- `python scripts/b7_api_lab.py --live` exercises desktop/mobile discovery and preview, flag citation, verification and annex download with a temporary Keycloak realm.
- `python scripts/b7_api_lab.py --workflow` exercises signed collection and verifies the retained manifests against persisted enclave receipts after the worker restarts.
- `python -m pytest -o addopts= -q libs/trace_evidence/tests apps/worker-core/tests/test_b6_controls.py apps/api/tests/test_b75_capture_index.py` checks signed local WORM integrity and bridge regressions.
- Run the web lint, typecheck, Vitest, production build and demo Chromium suites.

Repeat on district and state staging with retained storage, approved enclave signing keys and real capture collection.

## Local results

| Check | Result |
| --- | --- |
| Signed capture and bridge unit tests | 11 passed |
| Scoped evidence and bilingual notice integration (PostgreSQL/OPA/LibreOffice) | 2 passed |
| Vitest | 25 passed |
| Demo Chromium | 10 passed |
| Live Keycloak Chromium | 1 passed, including both profiles, flag citation, capture verification, artifact hashes and approved annex download |
| Temporal/NATS worker restart | Passed, five persisted captures verified against receipts |
| Ruff, mypy, ESLint and TypeScript | Passed |
| Production build | Passed, Vite reported large chunks |

The evidence integration tests verify both byte tampering and signature tampering, deny quarantined and cross-district artifact reads and compare the downloaded annex with the signed capture and approved notice version. The notice integration tests verify English and Tamil PDFs using LibreOffice. All 49 automated tests passed in their final runs. Test data and environments were disposable and isolated from operational systems.
