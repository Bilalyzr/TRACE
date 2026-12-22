# B6 durable dispatch and validation

**Local integration passed. Production acceptance remains open.** This record applies to the modified checkout based on 6686879. No production data, deployment, notice transmission or existing database was used.

## Production path

1. Apply [0005_durable_dispatch](../apps/api/db/versions/0005_durable_dispatch.py) with Alembic before deploying the API or workers. Drain old in-memory workflow runs on the old worker version first. The new production worker registers the operation-backed IndicatorWorkflow and its four activities. The legacy batch, planner and notice workflows remain available for the simulation tests. Back up before migration. Do not downgrade and drop pending operations.
2. Confirmed ingestion inserts one operation per eligible suspect URL or domain per batch with its mentions. A mapping preview, rejected row, duplicate upload or victim-only identifier produces no work. Whitelisted targets are blocked. Manual lookup and explicit recollection create fresh operation IDs. The [dispatcher](../apps/worker-core/src/trace_worker_core/dispatch.py) claims rows with SKIP LOCKED and starts Temporal with a stable indicator-OPERATION_UUID ID. A duplicate start after a lost response reconciles to that workflow.
3. The [bridge](../apps/worker-core/src/trace_worker_core/durable_bridge.py) stores each job before publishing, requires pinned signers and accepts signatures up to 300 seconds old with 30 seconds of future clock tolerance. Keep clocks synchronized. The enclave publishes a reference to the exact manifest object. Core checks job, URL, signer, manifest hash, signature and referenced artifacts. The committed job row prevents duplicate promotion. Rejections record a digest and reason in bridge_rejection. Evidence bytes stay outside Temporal and PostgreSQL.
4. [Durable activities](../apps/worker-core/src/trace_worker_core/durable_activities.py) reconstruct analysis inputs from the verified artifacts. Payment and OCR, kit analysis, deterministic classification, scoring and scoped graph correlation feed the API tables. Human review persists the decision before signal delivery. Confirmed decisions enable scheduled monitoring. A changed snapshot produces an alert with old and new values and capture references. Draft and approval recheck the assessment-bound evidence.
5. Inspect GET /v1/ingest/batches/{batch_id} and GET /v1/indicators/{indicator_id}/operations. The latter returns one row per job, or one row for an operation awaiting jobs. Inspect state, error_code and job_error. Dispatch retries up to eight times. Acquisition has two activity attempts with a 65-second result wait each. For failed captures investigate the rejection and storage records before using the authorized recollection route. Preserve the failed job. Investigate a failed review signal separately instead of replaying a decision against another assessment.

## Acceptance environment

Use separate credentials for every service. Deploy the API and core packages together as in the API image. Pre-create the four JetStream streams using the [broker initialization script](../deploy/compose/nats/init-streams.sh). Apply the updated ACLs for core_collect, core_enrich, enclave_collect and enclave_enrich consumers. Keep administrative credentials off workers.

- Core needs TRACE_DATABASE_URL, TRACE_NATS_URL, TRACE_TEMPORAL_ADDR, optional TRACE_TEMPORAL_NAMESPACE, TRACE_CORE_ED25519_PRIVATE_KEY_HEX and TRACE_ENCLAVE_TRUSTED_PUBLIC_KEYS_HEX. The API needs the same trusted enclave keys. The enclave needs TRACE_ENCLAVE_ED25519_PRIVATE_KEY_HEX, TRACE_CORE_TRUSTED_PUBLIC_KEYS_HEX and the approved proxy. Use comma-separated hex public keys.
- All three services require the same versioned RGW bucket with COMPLIANCE retention and separate least-privilege principals. Core needs access to read the bucket lock configuration and evidence versions. Set the RGW variables and TLS trust from the [deployment contract](../deploy/PHASE10.md). Compose requires the [acceptance overlay](../deploy/compose/b6-acceptance.yml) and separate internal storage networks terminating at site-managed TLS proxies. Verify the networks are internal and have no route between zones. The base Compose configuration alone cannot start the production core worker. Check the overlay with docker compose config -q without printing secrets.
- Enrichment uses the restricted DNS resolver. Optional TRACE_ENRICHMENT_GATEWAY points to a site-approved HTTPS endpoint reached through the guarded proxy with GET and a domain parameter. It must return the same domain and an observations array with observation_type and payload for rdap, tls or threat_intel. Unconfigured providers stay unchecked.
- TRACE_SYNTHETIC_RANGE=1 enables only the four documented lab URLs on scam-range.test in the API extractor. Compose supplies the proxy-side DNS alias. Keep this switch disabled outside isolated acceptance. State rehearsal requires an equivalent isolated lab origin and approved network policy.

## Reproduce the disposable test

On Windows set B6_PG_BIN to a PostgreSQL bin directory and B6_LAB_TOOLS to a directory containing verified temporal.exe and nats-server.exe. From the repository root with the project virtual environment run `python scripts/b6_local_lab.py`. This creates a temporary cluster on loopback and tears it down on exit. Use normal Python with assertions enabled.

The run used PostgreSQL 14, Temporal CLI 1.3.0 and NATS 2.10.26. The lab substitutes real[] for the unused vector column and omits vector installation and HNSW because pgvector was unavailable. It calls ingestion and verification services directly. Browser collection is replaced with synthetic artifacts including Scam Range cluster HTML. The real enclave collection handler signs the response. Enrichment responses are fixtures. Evidence uses local WORM storage. The restart recreates the Temporal worker and broker connection within the test process.

| Check | Observed result |
|---|---|
| Preview, confirmation, identical reupload | 0 operations on preview, 4 accepted, 4 duplicates, 4 indicators |
| Lost start response | Repeated dispatch started one logical workflow per indicator |
| Review and restart | 4 assessments, 4 durable decisions and 4 monitor jobs |
| Scheduled payment change | 5 total captures, 10 completed enclave jobs, 15 edges and 1 alert |
| Invalid messages and redelivery | 50 rejections across those 10 jobs for wrong job, wrong subject, altered payload, untrusted signer and duplicate |
| Corrupted manifest digest | Activity failed after retry, capture and assessment counts unchanged |
| No enclave response | Timeout exhausted with 2 stable job IDs and no additional capture |

Before closing B6, repeat the [demo](demo_script.md) on the target pgvector schema with gVisor, real browser profiles, approved providers, OCR, locked RGW and authenticated API access. Kill and restart separate API and worker processes during publication and result acknowledgment. Verify durable graph and alert reads, missing-object rejection, notice blocking and audit evidence. The local scenario does not certify these site checks.
