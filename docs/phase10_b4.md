# Phase 10 B4 recovery and backup readiness

## Local acceptance evidence

The tests ran with synthetic records and disposable Docker resources. The restore used a new PostgreSQL data directory and repository reconstructed from an encrypted restic snapshot. The source database was fenced before restoration. No operational data, credentials or notices were used or transmitted.

| Recovery check | Result |
|---|---|
| pgBackRest full and differential backups | Passed |
| Archived WAL retrieved and read-only repository verified | Passed |
| Encrypted restic snapshot and full data verification | Passed |
| Independent point-in-time restore | Passed |
| Acknowledged synthetic complaints recovered | 20 of 20 |
| Post-target change | Excluded |
| Post-restore write and audit append | Passed |
| RPO (target ≤ 900 seconds) | 28.353 seconds |
| RTO (target ≤ 14,400 seconds) | 85.968 seconds |

The timestamped [recovery evidence](phase10_b4_recovery.json) includes the snapshot ID, archived WAL segment, outage and restoration times, six-role API results, document digests and audit verification. The local drill used PostgreSQL 16, pgBackRest 2.60.2, restic 0.18.0 and an accelerated 0.25-second complaint cadence. The required site exercise uses the deployed operator and backup-tool versions, one complaint per minute for 20 minutes, and the actual independently hosted backup repository.

The restored records retained the Alembic revision, authorized PII decryption, the historical signed capture, verification and independent approval history, six document hashes and audit chain. The restricted audit writer could append while update, delete and truncate attempts were denied. A controlled mutation inside a rolled-back transaction was detected by the audit verifier. Post-restore API authorization used local signed test JWTs against real OPA. Live Keycloak and TOTP were already validated in B7.6, while the restored identity provider must be exercised in the deployment-specific drill.

The [RGW retention evidence](phase10_b4_rgw.json) records a real Ceph Squid 19.2.3 HTTPS test. An expired control version of the same key was successfully deleted. The original locked version denied deletion even after legal hold removal and its digest still matched. The local Ceph cluster used one in-memory OSD and a dedicated acceptance bucket. This proves the Object Lock API behavior, while independent durable evidence replication still requires site acceptance.

## Configuration and regression checks

- The backup job checks the read-only mirror has both backup and archive inventories, backs up into restic, then verifies a sample of offsite data.
- The recovery manifest renderer separates the original read-only repository from the new writable prefix and adjusts the database placement selector for the new cluster. It renders manifests without applying changes.
- Both Helm profiles passed lint and local manifest validation (62 state resources and 63 district resources). The separate recovery manifest was generated from the state render.
- Docker Compose configuration validation passed. Deployment of either profile remains a site exercise.
- Ten focused recovery manifest and retention-control tests passed. Python lint and library type checking passed. All 16 OPA policy tests passed. Frontend type-check, lint and 25 unit tests passed.
- The release regression exposed a shared quarantine-volume permission failure, a mixed-script OCR recognition failure and a PDF reader limitation. The deployment and test configuration now initialize a writable quarantine directory, the collector fails on a missing quarantine reference, and the OCR fallback recovers well-formed English IFSC candidates. The Tamil PDF gate uses a reader that recognizes complex glyph clusters. The original PDF content and Tamil acceptance assertions are preserved.
- The final complete Python regression recorded 160 passed, one failed, zero skipped and 91.04% library coverage (minimum 80%). The failed assertion was an unexpected HTTP 403 for a recollection request in the Phase 7 integration test. Both tests in that file passed in two reruns on fresh isolated database and OPA services, including the bilingual PDF assertions. The second rerun used the restricted audit writer and passed in 32.27 seconds. The reason for the intermittent 403 remains unconfirmed. The single-run zero-failure release gate remains open until a complete clean run is recorded.

## Reproduce the local drills

Run from the repository root with a project Python environment and isolated Docker host. The preloaded images are the PostgreSQL 16 pgvector image, API image, OPA, Temporal, Ceph Squid 19.2.3, Scam Range, mitmproxy and ClamAV with current signatures. Build the local acceptance images before running their respective drills.

```sh
docker build -t trace-b4-recovery:local -f scripts/b4-recovery.Dockerfile scripts
docker build -t trace-b4-rgw-client:local -f scripts/b4-rgw-client.Dockerfile scripts
docker build -t trace-b4-release:local -f scripts/b4-release.Dockerfile \
  --build-context enclave=apps/worker-enclave --build-context scam=scam-range scripts
python scripts/b4_recovery_drill.py --cadence-seconds 0.25
python scripts/b4_rgw_drill.py
python scripts/b7_api_lab.py --release
python scripts/b7_api_lab.py --release-notices
python -m pytest tests/security/test_b4_contracts.py
```

## Deployment release gates

The local drills exercise a POSIX pgBackRest repository, encrypted restic storage on a separate disposable volume, local evidence restoration and the actual RGW protocol. The production gate remains open until the following deployment-specific checks pass.

- Restore from the independently hosted S3/RGW backup repository in a separate district and state recovery environment, including continuous WAL and version-preserving evidence replication.
- Repeat the timed 20-minute complaint drill, verify all restored services and retain deployment-specific UTC evidence and digests.
- Record a complete release regression with zero failed or skipped tests.
- Run the district Compose and state staging walkthroughs described in the [demo script](demo_script.md). The current Docker engine lacks the required gVisor `runsc` runtime, and no separate staging context was provided.
- Record the release SHA and independent operator/reviewer acceptance for each deployment. Keep promotion on hold until the remaining checks pass.

See the [operator recovery runbook](runbooks/phase10.md) for production restore and release-gate instructions.
