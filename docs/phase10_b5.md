# B5 state recovery and acceptance

**Status** Local failure drills passed. Multi-zone acceptance is open. No cloud changes or production data migration were performed.

## Repeat the isolated drills

Run from the repository root on a disposable host. Use the project Python environment with Docker and preloaded PostgreSQL 16 Alpine, Valkey 8 Alpine, Temporal auto-setup 1.25.2 and trace-worker-core images for the first two commands. Use Linux with nats-py, nats-server 2.10.26, OpenBao 2.1.0 and OpenSSL on PATH for the last two.

```sh
python scripts/b5_data_drill.py
python scripts/b5_temporal_drill.py
python3 scripts/b5_jetstream_drill.py
python3 scripts/b5_bao_drill.py
```

| Fault | Observed interval | Evidence from one single-host run |
|---|---:|---|
| PostgreSQL writer killed | 4.64 s | Script promoted a physical standby, verified 100 of 100 synthetic pending reviews and a new write. Rebuilding redundancy was outside the drill. |
| Valkey primary killed | 10.48 s | Three Sentinels agreed on the new primary. A replicated marker survived and a new write succeeded. |
| Temporal instance killed | 15.62 s | Fresh client queried pending history and confirmed a test workflow through the second service. Shared database remained up. |
| JetStream collection leader killed before acknowledgement | 6.66 s | Leader election followed by redelivery, 11 unique messages including a new publish and zero outstanding acknowledgements. |
| OpenBao Raft leader killed | 7.00 s | Surviving quorum accepted writes over TLS. A separate restore recovered the expected record. Restore time excluded. |

These intervals measure different milestones. They do not establish an application recovery objective. The drills use synthetic data, scripted promotion or direct survivor connections where applicable and disposable credentials. Never reuse the lab's one-share unseal setup.

## State installation contract

State disables all six bundled stores. District keeps its single-instance profile. Before provisioning, record the chosen site operator or provider, approved version and digest, zones, endpoint, TLS trust, secret references, backup location, recovery objective and on-call owner for every dependency. Missing entries block release. The chart does not provision external services.

* Provide private Services in trace-core. Use the expected names and ports below. Verify ready endpoints and failover through each stable name from the actual clients. Match NetworkPolicy selectors including app=nats on broker pods. Keep enclave egress restricted.
* **nats** on 4222 needs three persistent JetStream voters on independent encrypted volumes across three zones. Provision all four collect and enrich streams with three replicas and replicated durable consumers. Retain subject ACLs. The Compose initializer defaults to district and checks replication with TRACE_PROFILE=state. Use a secure site administrator connection for state provisioning. Migrate existing streams explicitly.
* **valkey** on 6379 needs a managed writer endpoint that follows promotion, two replicas and automatic failover. Keep accepted work in durable storage. Verify reconnection using the application connection pool.
* **openbao** on 8200 needs three or five Raft voters with zone quorum, verified TLS, controlled unseal and encrypted offsite snapshots. Restore in an isolated network with escrowed keys before authorizing cutover.
* **prometheus** on 9090 must expose a deduplicating query layer over two independently stored replicas. Supply distributed **loki** on 3100 and **tempo** on 3200 with OTLP on 4317 and replicated object storage. Configure trace-grafana with shared GF_DATABASE_HOST, GF_DATABASE_NAME, GF_DATABASE_USER, GF_DATABASE_PASSWORD and GF_SECURITY_SECRET_KEY. Enforce verified database TLS. Provide shared HA storage for Langfuse.
* Use the Crunchy PostgreSQL operator with three PostgreSQL 16 instances, strict synchronous replication and independent storage. Verify backup recovery, fencing and automatic promotion. Strict mode can pause writes without a synchronous peer. Supply redundant Temporal frontend, history, matching and worker services with HA persistence and **temporal-frontend** on 7233.
* Supply three zones with independent private routing, redundant approved egress proxies and no direct private internet route. Reserve three compatible GPU slots per zone for six running inference pods plus recovery capacity. Ensure model volumes support simultaneous multi-zone reads. Check capacity and GPU instance replacements in the OpenTofu plan before applying. Provide redundant ingress, DNS, identity, evidence storage and control plane.

## Staging acceptance and rollback

1. Use a dedicated staging context. Validate both Helm profiles with scripts/validate_mirror.sh and the verified mirror directory. Run `python scripts/check_state_placement.py --context STAGING` before faults and again after full recovery. It reads nodes and pods in the default TRACE namespaces and requires ready application replicas across two zones and database instances across three. Independently inspect managed service voters, endpoints, replication lag and volume placement.
2. Migrate one dependency at a time. Quiesce writes, snapshot and test restore, record stream offsets, pending review IDs, workflow histories, evidence counts and audit chain head. Fence the previous writer before promotion. Switch the stable endpoint, reconnect clients and reconcile records before reopening traffic. Keep the old writer fenced.
3. Run a real collection and leave a verification pending. Fail each leader separately under site change control. Verify retries, redelivery, one durable outcome per accepted ID, review completion, audit continuity and rejection of unauthorized access. Repeat database promotion during active Temporal processing. Restore full redundancy between faults.
4. Record a timestamped metric, log marker and trace ID. Drain a collector node. Submit a second marker through TRACE. Query both timestamps via Grafana and each backend, verify metric deduplication and retrieve both trace IDs. Retain query results.
5. Drain one staging zone respecting disruption budgets. Verify surviving GPU endpoints serve all three models, scheduling recovers, enclave isolation holds and allowed private paths still work. Repeat reconciliation and telemetry checks. Restore the zone and verify quorum, replica catch-up and placement before testing another zone.
6. Record fault and recovery timestamps, acknowledged and recovered IDs, audit verification, policy results and signed operator evidence per fault. Any missing work, authorization bypass, broken history or missed site objective blocks release. Stop writes on failure. Fence the new writer, reconcile post-cutover changes into the rollback target, verify integrity and only then restore routing to a single writer.
