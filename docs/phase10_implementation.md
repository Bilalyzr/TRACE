# TRACE Phase 10 implementation plan — release blockers and frontend readiness

**Status** Open. This document defines the work and evidence required for acceptance. It does not certify a deployment.

Start with the [deployment contract](../deploy/PHASE10.md). Run commands from the repository root on a dedicated Linux build or acceptance host. Use separate credentials, buckets, databases and cluster contexts for acceptance. Keep secrets, raw evidence, model weights and generated bundles outside Git.

## Build order

B1–B6 cover deployment and recovery. B7 covers the live workbench. Begin B7 contract design after B1 and finish integration against B6 before the final recovery drill.

| Order | ID | Owner | Deliverable | Prerequisite |
|---|---|---|---|---|
| 1 | B1 | Platform | Repeatable native validation | Approved build host |
| 2 | B2 | Platform and security | Verified Docker and Kubernetes sandboxes | B1 |
| 3 | B3 | ML and release engineering | Approved models and signed offline bundle | B1 |
| 4 | B6 | Backend | Automatic ingestion through durable signed results | B2, B3 and isolated PostgreSQL, NATS, Temporal and RGW |
| 5 | B5 | Platform and SRE | State service failover | B1, B6 and a multi-zone test cluster |
| 6 | B7 | API, web, identity and QA | Live bilingual workbench and authorization evidence | B1, B6 and acceptance Keycloak |
| 7 | B4 | SRE and security | Production-like recovery, isolation and demo evidence | All previous rows |

Keep district and state results separate. District permits a single node and private inference endpoints. State requires tested redundancy. Neither profile may bypass signature verification, evidence retention, network isolation or gVisor.

## B1 — Make validation repeatable

**Change** [validation script](../scripts/validate_deployment.sh), [Helm chart](../deploy/helm/trace/Chart.yaml), [OpenTofu root](../deploy/tofu/main.tf.json), [Ansible dependencies](../deploy/ansible/requirements.yml) and the release CI workflow.

- [ ] Build a Linux runner with pinned Helm 3, OpenTofu, Ansible Core, ansible-lint, OPA, Python 3.12, PyYAML, GNU tar, cosign and skopeo. Record versions and verified tool digests. Resolve DNS and registry access on the connected builder only.
- [ ] Populate an approved provider mirror, commit the reviewed OpenTofu dependency lock, and stage Ansible collections. Repeat validation on a fresh disconnected runner. Do not grant the Core Zone internet access to fix a build failure.
- [ ] Render both Helm profiles. Validate resource schemas against the target Kubernetes version and installed operator CRDs. Check service selectors, secret references, storage classes, namespace isolation and image availability. Compare chart copies of Rego, NATS, realm and proxy configuration with their reviewed sources.
- [ ] Add a CI job that runs the commands below, preserves nonzero exit codes and archives sanitized results. Run a server-side dry-run in a disposable cluster with the namespaces and CRDs already installed.

~~~bash
set -euo pipefail
ansible-galaxy collection install -r deploy/ansible/requirements.yml
bash scripts/validate_deployment.sh
opa test policies/
helm template trace deploy/helm/trace > "$ARTIFACTS/state.yaml"
helm template trace deploy/helm/trace -f deploy/helm/trace/district.yaml > "$ARTIFACTS/district.yaml"
for profile in district state; do
  kubectl --context "$TEST_CONTEXT" apply --dry-run=server -f "$ARTIFACTS/$profile.yaml"
done
~~~

Set ARTIFACTS to an existing private output directory. The validation script runs Helm lint and template, OpenTofu init and validate, ansible-lint and Bash syntax checks. Review the OpenTofu plan separately before any apply.

**Exit gate** Both native renders, schema checks, server dry-runs, OpenTofu validation, Ansible lint and OPA tests pass. A missing binary fails the job. Go syntax or YAML parsing alone does not clear this gate.

## B2 — Require gVisor and prove isolation

**Change** [district playbook](../deploy/ansible/district.yml), [Compose](../deploy/compose/docker-compose.yml), [zone policies](../deploy/helm/trace/templates/zones.yaml) and [enclave policies](../deploy/helm/trace/charts/trace-enclave/templates/isolation.yaml).

- [ ] Stage the approved runsc binary and checksum. Verify disk serial, backups, key escrow and host ownership before any LUKS operation. Review Ansible check mode on a disposable host. Do not authorize disk initialization for an existing volume.
- [ ] Register runsc in Docker for district. Separately install and register the containerd runsc handler on each Kubernetes enclave node. Verify labels, taints, tolerations and RuntimeClass scheduling. Reject a worker deployment if the handler is absent.
- [ ] Use a preloaded probe image and the isolated Compose project below. DEMO_ENV must reference a dedicated lab configuration. Check for port and volume conflicts before startup.

~~~bash
set -euo pipefail
docker info --format '{{json .Runtimes}}' | jq -e 'has("runsc")'
docker run --rm --pull=never --network none --runtime=runsc "$PROBE_IMAGE" /bin/true
dc() { docker compose -p trace-demo --env-file "$DEMO_ENV" -f deploy/compose/docker-compose.yml "$@"; }
dc config -q
dc up -d --pull never --no-build
docker inspect "$(dc ps -q worker-enclave)" --format '{{.HostConfig.Runtime}}' | grep -Fx runsc
dc exec -T worker-enclave pytest -q --tb=short tests/test_scam_range_gate.py
~~~

- [ ] Verify a lab GET succeeds through mitmproxy. Direct web egress, cloud metadata, core database/API access, form submission and body-bearing requests must fail. Confirm proxy and browser block logs independently. Stop ClamAV in the isolated lab and verify downloads remain quarantined. Restore it before continuing.
- [ ] Test NATS subject ACLs and untrusted signatures separately. Confirm the only cross-zone application path is signed NATS. Document restricted resolver, scanner and storage access. Confirm no collector can use RGW as a general-purpose data channel.

**Exit gate** Record runtime inspection, scheduled pod identity, CNI deny evidence and passing guardrail tests on both profiles. If a sandbox fails, stop the affected workers. Never substitute runc.

## B3 — Pin models and build the disconnected release

**Change** [model manifest](../models/manifest.yaml), [input validator](../scripts/check_release_inputs.py), [bundle builder](../scripts/build_offline_bundle.sh) and [inference values](../deploy/helm/trace/charts/trace-inference/values.yaml).

| Required ID | Consumer |
|---|---|
| Qwen3-14B | District GPU option |
| Qwen3-32B | State language inference |
| Qwen2.5-VL-7B-Instruct | Vision inference |
| bge-m3 | TEI embeddings |

- [ ] Obtain licensed artifacts and immutable upstream revisions. Record source, licence, tokenizer, weight format and reviewer. Verify the existing BGE-M3 and GLiNER entries. Replace or retire the 8B entry whose digest equals SHA-256 of the empty file. The validator checks every retained manifest entry.
- [ ] Package each approved directory as weights/ID.tar with one top-level ID directory. Normalize order, ownership, timestamps and modes. Hash the exact tar bytes. Independently compare against the approved release record before updating weights_sha256. Never invent hashes or automatically trust downloaded bytes.
- [ ] Stage the [documented release inputs](../deploy/PHASE10.md#disconnected-release), including wheels, Tamil fonts, IFSC, licensed GeoIP/ASN datasets, runsc, signature databases and all images. Include operator-injected images and Compose images. Verify that each signed digest corresponds to its intended rendered image and target architecture.
- [ ] From a clean committed release, supply COSIGN_KEY, COSIGN_PUBLIC_KEY and IMAGE_PUBLIC_KEY through the release secret provider. Build twice into new output paths. The detached signatures may differ.

~~~bash
set -euo pipefail
bash scripts/build_offline_bundle.sh "$INPUT" "$ARTIFACTS/trace-a.tar"
bash scripts/build_offline_bundle.sh "$INPUT" "$ARTIFACTS/trace-b.tar"
cmp "$ARTIFACTS/trace-a.tar" "$ARTIFACTS/trace-b.tar"
cosign verify-blob --insecure-ignore-tlog --key "$COSIGN_PUBLIC_KEY" \
  --signature "$ARTIFACTS/trace-a.tar.sig" "$ARTIFACTS/trace-a.tar"
~~~

- [ ] Verify the release key through a separate trust channel. On a clean disconnected host, verify before extraction, check every checksum, import OCI images, install wheels without an index and load models locally. Run guided JSON generation, vision and embedding requests. Repeat with a corrupted copy and confirm rejection before installation.

**Exit gate** Matching archive bytes, valid signature and digests, tamper rejection, successful offline installation and zero external downloads. Preserve the previous signed bundle for rollback.

## B6 — Connect Temporal to the signed enclave bridge

**Implementation status** The [B6 validation record](phase10_b6.md) covers the durable production path and disposable service tests. Keep B6 open until the live gVisor and RGW rehearsal is complete.

1. [ ] **Dispatch after confirmed ingestion.** In [ingest_service.py](../apps/api/src/trace_api/services/ingest_service.py) persist an outbox item in the same transaction as each eligible indicator. Do not dispatch mapping previews, rejected rows or victim-attributed identifiers. Add an Alembic migration with a unique logical operation key. Start IndicatorWorkflow from a retryable dispatcher using a stable workflow ID. Make intentional recollections distinct from duplicate deliveries.
2. [ ] **Implement the bridge.** Implement EnclaveBridgeProtocol with managed NATS connections, durable result consumers and bounded timeouts. Persist the association between job ID, activity, workflow, expected subject and indicator in core before publication. Reuse the logical job ID across retries. Publish only the allowlisted [contract fields](../libs/trace_domain/src/trace_domain/contracts.py). Never include narrative, victim data or internal case metadata.
3. [ ] **Verify and persist.** Require pinned Ed25519 keys on both sides. Check signature, subject, schema, signer, job correlation and replay window before accepting results. Reject unsolicited or mismatched responses. Carry a version-addressed manifest reference and digest when needed. Verify manifest signature and artifact digests against RGW before marking capture successful. Commit the result and deduplication key before acknowledging the message.
4. [ ] **Replace transient state.** Inject PostgreSQL repositories for registry, captures, observations, artifacts, edges, clusters, assessments, monitor jobs and alerts. Use transactional writes and uniqueness constraints. Store evidence bytes only in locked storage. Ensure API reads and workers share the same records. Fail production startup when required keys, bridge or storage are absent.
5. [ ] **Complete the workflow.** Feed verified results into payment, OCR, classification, scoring, correlation and monitoring. Persist the human verification signal and final decision. Route provider access through approved paths. Surface failures with job IDs and failure codes instead of returning empty success.

| Acceptance fault | Required result |
|---|---|
| Worker exits after database commit but before publish | Dispatcher recovers the job exactly once logically |
| Result arrives twice or after worker restart | One durable result and no duplicate downstream actions |
| Wrong subject, key, job ID or altered payload | Rejected and audited without promotion |
| Missing artifact or changed digest | Verification fails and notice generation stays blocked |
| Retry window exhausted | Visible failed job with controlled retry and no fabricated capture |
| API and worker restart | Timeline, graph, decisions and scheduled alerts survive |

**Exit gate** Upload the synthetic CSV in the [demo](demo_script.md). Trace a single operation from accepted batch through signed requests, verified results, persisted assessment and alert. Require automatic dispatch without manual lookup. Replay and restart tests must use real infrastructure.

## B5 — Remove state-level single points of failure

See the [B5 implementation, local drill results and staging gates](phase10_b5.md). Live acceptance remains open.

**Change** [state values](../deploy/helm/trace/values.yaml), [core chart](../deploy/helm/trace/charts/trace-core/values.yaml), [observability chart](../deploy/helm/trace/charts/trace-observability/values.yaml) and [AWS modules](../deploy/tofu/main.tf.json). Preserve the [district overlay](../deploy/helm/trace/district.yaml).

The table proposes a state baseline. Record the selected operator or managed service, versions, zone placement, credentials, endpoint and recovery procedure before provisioning.

| Service | State implementation | Failure drill |
|---|---|---|
| NATS JetStream | Three persistent nodes, independent volumes, replica count three for both streams, durable consumers and subject ACLs | Stop the leader during collection and reconcile acknowledgements |
| Valkey | Primary, replicas and three independent Sentinel voters or managed failover, compatible client discovery | Fail the primary and confirm reconnect without losing durable work |
| OpenBao | Three or five Raft voters, verified TLS, controlled unseal and encrypted snapshots | Lose a leader, retain quorum and test isolated snapshot recovery |
| Observability | Redundant collectors, two Prometheus replicas with deduplication, shared Grafana DB, distributed Loki and Tempo backed by object storage | Drain a node and confirm historical and new telemetry remain queryable |
| PostgreSQL and Temporal | Three PostgreSQL instances across failure domains, redundant Temporal services and durable history | Fail over during an active workflow and a pending verification |
| Network and GPU | Extend the single-AZ reference across zones. Reserve GPU capacity and secure private routing | Drain a zone and verify scheduling, inference and isolation |

- [ ] Add explicit chart switches to disable bundled singleton resources when external services own the endpoints. Ensure state values cannot silently select district defaults. Configure anti-affinity, disruption budgets, readiness and storage per replica.
- [ ] Migrate one service at a time. Snapshot before cutover, fence the old writer, reconcile counts and verify client reconnects. Keep the old service fenced until rollback or acceptance. Do not enable two active writers.

**Exit gate** A single node or zone outage cannot lose accepted work, bypass authorization or erase audit history. Save service-specific failover times and data reconciliation results.

## B7 — Complete the live forensic workbench

Follow the [frontend implementation checklist](phase10_implementation.mf). Complete these steps in order.

1. Establish reproducible browser checks and a separate live Keycloak acceptance environment.
2. Expose authoritative verifier, whitelist override and pending approval data. Enforce four-eyes controls on every approval.
3. Add scoped complaint lookup, workflow progress and durable graph hypothesis decisions.
4. Connect capture discovery, integrity verification and versioned evidence annex downloads.
5. Rehearse the bilingual workflow with real services, including denial, stale-session, retry and tamper cases.

**Exit gate** Attach separate demo and live reports. All six roles must pass scope and direct-route checks. Require zero failures and skips, matching document and evidence hashes, and a verified audit chain. Keep B7 open until the live run passes.

## B4 — Prove production recovery and demo readiness

Use [database and backup manifests](../deploy/helm/trace/charts/trace-core/templates/database.yaml), the [RGW verification script](../scripts/verify_rgw_lock.py), [operational runbooks](runbooks/phase10.md) and [demo script](demo_script.md).

The [B4 acceptance record](phase10_b4.md) contains measured local recovery and retention results and outstanding deployment gates.

- [ ] **Storage.** Use a dedicated bucket ending in -acceptance with Object Lock enabled at creation. Set TRACE_EVIDENCE_BACKEND=rgw, endpoint, bucket, approved retention and test credentials. Run `python scripts/verify_rgw_lock.py`. It creates a retained test object and attempts deletion of that version. Confirm the test principal has version-delete permission so an IAM denial cannot masquerade as retention enforcement. Verify old versions remain readable after a new write.
- [ ] **Recovery.** Check pgBackRest full and differential backups, continuous WAL arrival, the read-only repository mirror, encrypted restic offsite snapshots and evidence replication. Restore into a separate cluster following the runbook. Record UTC outage time T0, newest recovered acknowledged commit Tc and verified service restoration T1. Require T0 − Tc ≤ 900 seconds and T1 − T0 ≤ 14,400 seconds. Measure both. A configured archive interval does not prove either target.
- [ ] **Security.** Exercise all six roles, district isolation, MFA enrollment, fresh approval authentication, self-approval rejection, whitelist override history, audit writer restrictions and tamper detection. Confirm the restored system can still decrypt authorized records and verify historical signatures.
- [ ] **Demo.** Complete the entire district Compose walkthrough, then repeat on state staging. Include QR/OCR, the three-site cluster, human verification, bilingual notices, a scheduled monitoring change and audit verification. Record the first failed checkpoint and repeat after remediation. Never transmit a notice.
- [ ] **Regression.** Point TRACE_DATABASE_URL and TRACE_AUDIT_DATABASE_URL at the same disposable database ending in _test. Confirm the target before running destructive fixtures. Start the required infrastructure and run the release suite.

~~~bash
set -euo pipefail
ruff check
mypy libs/
opa test policies/
pytest --cov=libs --cov-fail-under=80 -q --tb=short
(cd apps/web && npm run lint && npm run typecheck && npx --no-install vitest run)
~~~

**Exit gate** Zero failed or skipped acceptance tests, library coverage at least 80%, complete demo evidence, verified isolated restore and both recovery targets met. On a failed gate halt promotion, retain logs and revert to the last verified release through GitOps. Restore data only under the approved recovery procedure.

## Release evidence checklist

Store this record with each release candidate. Link to redacted artifacts in the restricted release store. Never include tokens, private keys, unredacted complaints or credential-bearing environment files.

| Gate | Required evidence | Initial status |
|---|---|---|
| B1 | Tool versions, CI run, rendered manifests and validation logs | Open |
| B2 | Runtime inspections, network denials and browser guardrail results | Open |
| B3 | Manifest revision, image digests, archive hash and offline installation log | Open |
| B6 | Workflow and job correlation, restart and duplicate-delivery results | Open |
| B5 | Service topology, fault timeline and reconciliation report | Open |
| B7 | API contract revision, six-role matrix, EN/TA browser reports, evidence and audit verification results | Open |
| B4 | Retention evidence, measured RPO/RTO, regression counts and both demos | Open |

Record release SHA, profile, cluster, operator, reviewer and UTC timestamp for each row. Mark a row complete only when its reviewer can reproduce the result from the attached evidence.
