# TRACE production-like prototype validation

**Decision — hold promotion.** The first meaningful live milestone is four confirmed complaints producing four independently verifiable captures after a worker restart. A successful dashboard demo cannot establish that result.

## Baseline inspected before B1–B3 changes

See the [updated validation record](phase10_b1_b3.md) for the later implementation and test results.

Local HEAD was `6686879` with 88 status entries before this report. The tested working tree includes uncommitted changes. Freeze a reviewed release SHA before collecting acceptance evidence.

- B1 — No OpenTofu lock at `deploy/tofu/.terraform.lock.hcl`. Neither workflow in `.github/workflows` referenced validate_deployment, Helm or Tofu directly. Docker, kubectl and Node were discoverable on Windows PATH. Helm, tofu, ansible-lint, OPA, cosign and skopeo were absent from that PATH. Linux runner availability remains unverified.
- B3 — [Manifest](../models/manifest.yaml) lacks Qwen3-14B, Qwen3-32B and Qwen2.5-VL-7B-Instruct. The 8B digest represents an empty file. Verify bge-m3 and GLiNER against independently approved archives. Retire or correct invalid entries.
- B6 — [Worker](../apps/worker-core/src/trace_worker_core/workflows/worker.py) constructs CoreWorkflowActivities() without injecting a bridge. Start integration here before relying on UI results.
- B7 — [Web mode](../apps/web/src/lib/mode.ts) defaults to demo during development. Build with VITE_USE_MOCK_API=false and fail live setup if personas appear. Check proposed routes against deployed OpenAPI.

Focused Windows baseline from repository root

~~~powershell
.\.venv\Scripts\pytest.exe -o addopts='' -q --tb=short libs/trace_evidence/tests apps/worker-core/tests/test_ingest_and_watcher.py
~~~

Sandbox run had six passes and two failures including a denied hard link. Outside the sandbox all eight passed. This covers local fixtures only. No live service, browser, HA, storage retention or recovery gate was executed.

## Inputs to collect before booking a run

| Owner | Required record or provision |
|---|---|
| Release lead | Candidate SHA, signed rollback version, operator, independent reviewer, UTC window and restricted evidence location per profile |
| Platform | Connected Linux builder and clean disconnected runner, tool versions and digests from [B1](phase10_implementation.md), provider mirror and lock, staged collections, jq, kubectl, target Kubernetes version and CRDs, registry mirror, private ARTIFACTS directory and preloaded probe image |
| Site SRE | Dedicated district Docker lab and separate district/state Kubernetes contexts. Record CNI, mesh, DNS, CA, proxy, storage classes, operator versions, enclave nodes and runsc checks. Supply private district qwen, qwen-vl and tei endpoints, multi-zone state capacity and three GPU slots sized for the approved models |
| ML and release | Licensed model revisions, tokenizer and archive digests, image name-to-digest lock, offline wheels, Tamil fonts, IFSC, GeoIP/ASN, scanner signatures and trust roots per [bundle contract](../deploy/PHASE10.md#disconnected-release) |
| Backend and storage | Disposable PostgreSQL database ending in _test for both test URLs, separate restricted audit writer, Temporal namespace, JetStream streams and ACLs, Valkey, OpenBao, pinned signer identities, RGW bucket ending in -acceptance with approved retention, versioning and Object Lock at creation. Provision backup mirror and isolated restore destination |
| Identity and QA | Isolated Keycloak realm, issuer, client and redirect URIs, MFA, OPA policies, two synthetic districts, independent verifier and approver, six roles, Scam Range and known expected evidence. Agree SLA denominator, reporting window and time-saved baseline |

Record secret references only. Use the [namespace inventory](../deploy/PHASE10.md#secrets-and-storage). Confirm test database identity before destructive fixtures. Keep production data, private keys and browser sessions out of this repository.

## Execution and decision points

Use the [implementation commands](phase10_implementation.md) in the order below. Keep a separate [run sheet](phase10_runs.csv) per candidate. Split dry-runs across district and state contexts. The plan's example uses one TEST_CONTEXT for both renders, while the deployment contract requires separate clusters.

1. **B1** — Validate both renders, schemas, configuration parity, selectors, secrets and server dry-runs. Require native lint, OpenTofu validation and OPA tests on a disconnected runner. Archive CI exits. Review plans separately before provisioning.
2. **B2** — Prove Docker and containerd runsc independently. Inspect the scheduled worker. Demonstrate allowed lab GET via proxy and blocked direct, metadata, core and body-bearing traffic. Save browser, proxy and CNI logs. Verify quarantine during scanner outage, then restore scanning. Test broker ACLs separately from signer rejection. Stop unsandboxed workers.
3. **B3** — Build twice from identical inputs, compare archive bytes and verify the signature before extraction. Check every checksum, reject a corrupted copy and exercise text JSON, vision and embeddings disconnected. Record external download count of zero.
4. **B6** — Implement transactional outbox, stable workflow and job IDs, durable result consumer, verified versioned artifacts and PostgreSQL repositories. Commit before acknowledgment. Fail startup without required dependencies. Run the trace below before spending time on full rehearsals.
5. **B5** — State only. Replace singleton services and single-zone dependencies. Record topology and failover times for JetStream, Valkey, OpenBao, telemetry, PostgreSQL, Temporal and GPU routing. Interrupt an active collection and pending review, drain a zone and reconcile accepted work, audit and telemetry. Require no lost work or duplicate actions.
6. **B7** — Run [workbench checks](phase10_implementation.mf) separately in demo and live builds. For analyst, supervisor, legal reviewer, config admin, system admin and auditor compare navigation, direct URLs and API results with policy in both districts. Include expiry, logout, incorrect scope, MFA and stale writes. Check EN/TA at 375, 768, 1280 and 1440 px, graph decisions, evidence annex, ruleset deltas and scoped exports.
7. **B4** — Follow the [restore runbook](runbooks/phase10.md). Prove retention with a version-delete-capable test principal and readable earlier versions. Restore backups, WAL and replicated evidence in isolation. Verify decryption, signatures and audit history. Record outage T0, newest recovered acknowledged commit Tc and verified restoration T1 in UTC. Require T0 − Tc ≤ 900 s and T1 − T0 ≤ 14,400 s. Repeat the full demo on district Compose and state staging. Run the release suite with ≥80% library coverage and zero failed or skipped acceptance cases.

## First live trace and fault checks

Use the [four-row UTF-8 fixture and exact requests](demo_script.md). Use fresh IDs per run and identical bytes for the duplicate check. Keep lab sites isolated. Never send a notice.

| Checkpoint | Expected observation |
|---|---|
| Preview, reject and confirm | No preview or rejected-row dispatch. Confirm ncrp_standard, four accepted rows, zero victim phones in registry. Identical upload adds no logical jobs |
| Automatic dispatch | Trace batch → indicator → workflow → job → signed collection and enrichment → versioned capture → assessment. No manual lookup or complaint fields on NATS |
| Restart and replay | Stop after commit before publish, restart, redeliver result. One durable logical result per operation. Intentional recollection gets a new ID. API and worker restart preserves graph, alerts and decisions |
| Invalid result | Wrong subject, signer, job, stale message or altered bytes rejected and audited. Missing artifact blocks notice. Exhausted retries show job ID and failure code |
| Investigation | DEMO-001 shows desktop/mobile, QR, payment mapping, OCR and verified artifacts. DEMO-002 through 004 share corroborated merchant or favicon evidence. Shared hosting alone is insufficient |
| Approval | Pending draft returns 409, missing whitelist override returns 403. Deny self-approval. Independent legal reviewer uses fresh TOTP. Verify all 20 fields, Tamil text, certificate, version hashes and annex against approved manifest |
| Monitoring | Change only lab A payment handle. Wait for scheduled diff, acknowledge alert, preserve original capture, restore fixture and verify audit chain |

Stop at the first failed checkpoint. Preserve redacted IDs, UTC events, expected and observed results, counts and digests. Link the failed attempt and retest separately. Only close a gate after independent review. District results cannot certify state availability.
