# Phase 10 B7.6 acceptance record

## Local acceptance

The disposable local acceptance environment ran real PostgreSQL, OPA, Keycloak with TOTP, NATS JetStream and Temporal. The lab uses synthetic complaint records and a loopback-only Scam Range browser collector that signs its captures. The core worker, operation dispatch, database persistence, API and production web build execute their normal application paths. No notice was transmitted.

| Suite | Result |
|---|---|
| Production web build, TypeScript and ESLint | Passed |
| Web unit tests | 25 passed |
| Demo browser tests, English and Tamil | 10 passed |
| Joined live browser tests | 3 passed, zero skipped |
| PostgreSQL/OPA API integration, including KPI boundary cases | 3 passed |
| Graph review and monitoring API integration | 2 passed |
| OPA policy tests | 16 passed |
| Scam Range tests | 6 passed |
| Real QR decoder and English/Tamil Tesseract OCR in worker image | Passed |

The joined live test processed four accepted complaints and one rejected row for each locale. Its checkpoints covered mapping confirmation, rejection download, scoped masked complaint lookup, signed desktop and mobile evidence, QR extraction, human verification, persisted workflow completion, three-site graph membership, bilingual notice generation, verifier self-approval denial, independent legal approval with fresh TOTP, annex download, scheduled payment changes, and alert acknowledgement. The live suite checked page overflow at 375, 768, 1280 and 1440 pixels and the drawer at mobile sizes. The final live check verified the audit chain and matched the ruleset replay display to server deltas.

### Authorization results

| Persona | Navigation and direct route | API check |
|---|---|---|
| Analyst | Ingest allowed, config denied | Registry allowed, config denied, another district's record denied |
| Supervisor | Queue allowed, config denied | Registry allowed, config denied, session invalidation redirects to login |
| Legal reviewer | Notices allowed, ingest denied | Registry allowed, config denied |
| Auditor | Auditor console allowed, config editor denied | Registry and read-only configuration allowed, audit chain verified |
| Config admin | Config allowed, registry denied | Ruleset replay allowed, registry denied |
| System admin | Dashboard allowed, registry denied | Read-only configuration allowed, registry denied, sign-out verified |

Missing scope is rejected during live sign-in. A request without authentication returns 401. An expired idle session returns to sign-in. API checks separately exercise cross-district denial, all four export formats, and the approval and evidence integrity contracts.

### KPI definitions

The reporting window is the previous 30 days and is scoped to the authenticated unit and district. HQ statewide principals can view statewide totals.

- G1 uses the approved provisional baseline of 30 minutes per completed investigation. Estimated savings equal this baseline minus elapsed queue-to-human-verification time for each qualifying completed operation. This estimate can be negative.
- G3 uses every accepted non-monitor collection operation enqueued in the window as its denominator. Its numerator is the number with completed human verification within four hours of enqueue, inclusive. Pending and failed operations remain in the denominator. The dashboard separately reports pending operations.
- Empty measurement cohorts produce null rates. Recent batches come from persisted schema-confirmed ingestion records.

Published ruleset candidates and legacy history are visible together. Generic ruleset writes and rollback are guarded until runtime activation is coordinated with deployment.

## Reproduction

With the development environment installed and the acceptance Docker images available, run from the repository root.

```sh
python scripts/b7_api_lab.py --joined-live
python scripts/b7_api_lab.py --evidence
python scripts/b7_api_lab.py --graph
```

From `apps/web`, run the demo and frontend checks.

```sh
npm run typecheck
npm run lint
npm run test
npm run build
npm run test:e2e
```

The local Docker lab generates throwaway authentication credentials and evidence. Its results are separate from the production deployment records.

## District and state release gates

| Environment | Status |
|---|---|
| Local synthetic integration | Passed |
| District Compose acceptance on Linux with gVisor | Pending |
| State staging acceptance | Pending |

The full deployment walkthrough requires a Linux Docker host with `runsc`, the B6 acceptance configuration and the district/state staging services described in the [demo script](demo_script.md). Retain deployment-specific scope matrices, document and evidence digests, audit-chain reports and zero-skip test results on those environments. The B7 production release gate remains open until they pass.
