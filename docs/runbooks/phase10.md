# TRACE operations

Record the operator, ticket, cluster, release SHA, UTC times and redacted evidence for every drill. Use synthetic records on a separate namespace and isolated network. Never restore over the live cluster.

## Backup and restore drill

1. Confirm the Crunchy operator shows three healthy instances in state mode, one leader and two replicas. Confirm WAL archiving and a successful full pgBackRest backup before admitting writes. In the primary run `SHOW archive_mode`, `SHOW archive_timeout`, and `SELECT archived_count,last_archived_wal,last_archived_time,failed_count,last_failed_time FROM pg_stat_archiver`. In the pgBackRest container run `pgbackrest --stanza=db check` and `pgbackrest --stanza=db info`. Investigate any increasing failure count. Force a WAL switch during drills with `SELECT pg_switch_wal()` and check the segment arrives in RGW.
2. The chart requests a five-minute WAL switch, weekly fulls and daily differentials. Provision a consistent mirror of the repo1 prefix on the read-only backup PVC. Confirm that `backup/db/backup.info` and `archive/db/archive.info` both exist in the mounted repository root. Verify the mirrored backup inventory and required WAL with pgBackRest's `verify` command against the read-only POSIX mirror. If the repository itself is encrypted, supply its approved cipher configuration. Initialize an independent encrypted restic repository once with `restic init` using the offsite credentials. The scheduled job verifies a sample of data after each successful snapshot. Run `restic snapshots --tag trace-pgbackrest` and `restic check --read-data-subset=5%`. Compare the snapshot against the pgBackRest inventory. Daily restic copies alone cannot meet the 15-minute RPO. Keep continuous WAL on independent infrastructure and replicate the locked evidence bucket with versions and retention preserved.
3. Write an identified synthetic complaint every minute for 20 minutes. Record each acknowledged ID and commit time outside the cluster. Record outage time T0, fence application writes and suspend GitOps reconciliation for the recovery target. Start the RTO clock at T0 including infrastructure, key access, restore and validation.
4. In a separate recovery cluster provision the same operator, pgvector-enabled image and CA trust. Generate a restore manifest from the original rendered PostgresCluster using the command below. The data source uses read-only credentials for the historical repository, while the new cluster has independent writable credentials and a different backup prefix. The operator sets the promotion action when a time target is specified. Check the rendered manifest with a server-side dry run on the isolated recovery context before applying under the drill ticket. For offsite-only recovery first run `restic restore <snapshot> --target /restore`, verify the recovered backup inventory and rehydrate an isolated RGW prefix. Do not promote two primaries.
5. Verify Alembic revision, replica streaming, complaint IDs, pgcrypto decryption by authorized supervisor only, signed capture manifests, document SHA-256 and `GET /v1/audit/verify-chain`. Verify a synthetic new write and audit append. Record T1 when a user can work successfully. Calculate RPO from T0 minus newest recovered acknowledged commit, and RTO from T1 minus T0. Fail the exercise if loss exceeds 900 seconds, recovery exceeds 14,400 seconds, or any integrity check fails. Record actual results and retain the old deployment fenced until approved cutover.

~~~bash
python scripts/render_recovery_cluster.py source-postgrescluster.yaml \
  --name trace-db-recovery --namespace trace-recovery --target "$PITR_UTC" \
  --backup-prefix /trace/recovery/approved-drill-id \
  --read-secret pgbackrest-source-reader --write-secret pgbackrest-recovery-writer \
  > recovery-postgrescluster.yaml
kubectl --context "$RECOVERY_CONTEXT" apply --dry-run=server -f recovery-postgrescluster.yaml
~~~

Use the [Crunchy operator recovery reference](https://access.crunchydata.com/documentation/postgres-operator/latest/tutorials/backups-disaster-recovery/disaster-recovery) matching the deployed operator version. Confirm that the target is absent and the source repository grant is read-only before applying. Preserve all evidence and audit hash records separately for each deployment.

The Object Lock acceptance probe creates two versions of a new synthetic key. The second has short explicit compliance retention and an active legal hold. After expiry it must deny version deletion until the hold is released. A successful delete after release shows that the test principal can delete a version of that same key. The original retained version must still deny deletion with its hold off and match its original digest. The dedicated acceptance bucket's test policy must permit the expired-control operation. Record a failure if it does not. Never run this probe against operational evidence.

### B2 local multisite exercise

From the repository root, with Docker running Linux containers, the TRACE virtual environment and both cached images (`quay.io/ceph/ceph:v19.2.7` and `trace-b4-rgw-client:local`), run `python -B scripts/b2_lab.py`. Allow several minutes. The lab creates two disposable single-node clusters with separate 8 GiB sparse BlueStore files on Docker volumes. It uses an internal network, temporary credentials and a lab-only TLS certificate. It does not use the demo database, evidence volumes or site credentials. The stack removes its own containers and volumes on exit.

Preload the B2 image with `docker pull quay.io/ceph/ceph:v19.2.7@sha256:3fc0a79f1c671f0e75be24ba77a4ab32227e5ea080e16dfc0840a1dc6c30bf7e`. The drill runs offline with that digest. The B4 single-zone image lacks the multisite Object Lock metadata fix.

1. Provision the bucket with versioning and Object Lock enabled. In the empty lab, set a one-day default COMPLIANCE rule on the source. Wait for native replication of the rule. Abort if it fails to arrive. Never supply a local rule on the standby. Never switch a deployed read-only zone to writable to run this test.
2. After the role change and restart, confirm the non-master zone is read-only and both endpoints pass worker policy checks before sending synthetic evidence to the primary. Verify the bucket default with a write without explicit retention headers. Exercise the independent hold and expiry controls above.
3. Record two different payloads under one key. Require both original version IDs, SHA-256 digests, retention deadlines and opposite hold states on the replica. A synchronized shard count alone is insufficient.
4. Stop the source, restart the standby from disk, and repeat the metadata and byte checks against the standby endpoint. A digest from the other version must be rejected. Treat missing default retention or a shorter deadline as a failed exercise.
5. Site acceptance separately requires independent failure domains, approved site-specific retention, TLS and least-privilege credentials, an authorized outage exercise and reviewer evidence. This local command must never target a live bucket.

For a non-mutating preflight, use `python -B scripts/verify_rgw_lock.py --policy-only` separately against each dedicated acceptance endpoint. Supply the existing RGW configuration, trusted CA, read-only credentials, `TRACE_EVIDENCE_BACKEND=rgw`, a bucket ending in `-acceptance` and the independently approved `TRACE_RETENTION_DAYS`. The principal needs bucket versioning and Object Lock configuration read permissions. The worker also needs these permissions at startup. Omit the flag only for the authorized write and expiry drill.

Check policy after the replication period commits, after each restart and before considering promotion. A missing rule blocks write acceptance even if existing objects verify. Preserve the per-version results and keep the destination read-only. Have the storage owner reconcile the configuration through supported deployment tooling and repeat the full drill. Do not infer defaults from the primary, cached responses or a successful sync status.

## Key rotation

- **Ed25519** Generate a new signing key inside the approved secret boundary. Publish only its public hex alongside the old key in each consumer trust list. Require nonempty pinned trust lists at both ends. Roll consumers, then producers, and test collect and enrich round trips. Verify an unlisted signer is rejected. Drain old JetStream messages before removing old transport trust. Archive historical manifest public keys permanently. Roll back by selecting the previous producer key while both keys remain trusted.
- **OpenBao** Confirm unsealed status, quorum where deployed, working recovery shares and a restorable snapshot. Use `bao operator raft snapshot save` for integrated storage. Rotate encryption material with `bao operator rotate`, check `bao operator key-status`, then rotate application KV secret versions and reload consumers. Rekey unseal shares separately under quorum. Never place recovery shares, signing keys or tokens in Git or job logs.
- **pgcrypto** The application currently uses one active PII key. Stop ingestion, writes, and decrypting sessions during rotation. Preserve both versions in OpenBao and take a tested backup. Use a restricted maintenance client with bound parameters and disabled statement parameter logging. In a transaction lock complaint and mention, re-encrypt each non-null `complaint.victim_pii_enc` and `mention.encrypted_value` via `pgp_sym_encrypt(pgp_sym_decrypt(column, $1), $2, 'cipher-algo=aes256, s2k-mode=3')`. Compare row counts and decryptability without printing plaintext. Roll back on discrepancy. Commit, switch to the new KV version, restart all consumers, verify scoped reads and audit events, then reopen traffic. Retain old keys through the last backup that requires them.

## Add a TI connector

1. In `libs/trace_connectors/src/trace_connectors` subclass `BaseConnector` alongside `builtin.py`. Define immutable ConnectorMetadata with unique name, lookup or feed, refresh schedule, licence, Admiralty grade and disabled initial state.
2. Implement async `lookup(indicator_type, value)` returning ConnectorObservation. Validate supported types, timeout, bounded retries, rate limit and expiry. Pass only canonical indicators to approved enclave destinations. Isolate credentials in an enclave secret. Keep a provider failure distinct from a negative lookup.
3. Export the class in the SDK and explicitly register it in the enclave enrichment path. Test hit, miss, timeout, invalid response and disabled state with lawful lab fixtures. Run `pytest -q libs/trace_connectors/tests`. Verify provenance in the observation record and verify a hit cannot confirm fraud. Review licence and egress changes before enabling. Disable and revoke the token on rollback.

## Publish a ruleset

Use a config admin token and a trusted API origin. Record the previous version and review the candidate diff before publishing.

~~~bash
set -euo pipefail
api() { curl -fsS -H "Authorization: Bearer $CONFIG_TOKEN" -H 'Content-Type: application/json' "$@"; }
api "$API/v1/config/rulesets"
jq -n --rawfile y "$RULES" '{payload:{yaml_content:$y},limit:100}' > preview.json
api -X POST --data-binary @preview.json "$API/v1/config/rulesets/dry-run"
~~~

Reject empty baselines, unexpected severity downgrades, whitelist suppression failures and unexplained payment deltas. Save the preview and peer approval. Publish once, rescore a synthetic case and verify the effective version in the assessment.

~~~bash
jq --arg tag "$NEW_VERSION" '{version_tag:$tag,payload}' preview.json > publish.json
api -X PUT --data-binary @publish.json "$API/v1/config/rulesets"
~~~

On regression POST `{"target_version_tag":"<previous version>"}` to `/v1/config/rulesets/rollback`. Verify on a new assessment and preserve the audit records.

## Whitelist conflict

Freeze notice drafting. Review the canonical domain, active whitelist entry, registration data, capture timestamp, evidence digest and latest confirmed verification. Keep legitimate domains blocked. For an independently authorized exception, a different supervisor must reauthenticate and POST to `/v1/assessments/{id}/whitelist-override?reason=<ticket>`. Use an opaque ticket reference because URLs can be logged. Check the append-only decision against the current verification. Do not send a client approval flag. Recheck the whitelist before drafting and approval. If the decision is stale, reverify and obtain a new decision. A separate eligible approver must complete step-up. Export only for human review.
