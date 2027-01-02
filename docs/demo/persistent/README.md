# TRACE | Persistent hackathon demo

Use File Explorer to open this directory on the prepared Windows laptop. **Port 4197** belongs to this demo. The earlier temporary session on 4187 has separate passwords and data. Use only synthetic fixtures.

## Daily controls

| Double-click | Effect |
| --- | --- |
| [Start.cmd](Start.cmd) | With Docker Desktop running, starts the saved containers, checks readiness and opens [TRACE](http://127.0.0.1:4197/login). Safe to run again. Allow several minutes for a cold start. |
| [Logins.cmd](Logins.cmd) | Privately displays five stable passwords and matching six-digit codes. Codes refresh every 30 seconds. Close this window before projecting. |
| [Health.cmd](Health.cmd) | Checks all container states plus web, API, Keycloak discovery, PostgreSQL, NATS, Temporal, both worker readiness files and RGW compliance retention. |
| [Rotate.cmd](Rotate.cmd) | After drafting, switches the synthetic payment identifier and brings all enabled monitor jobs forward. Repeating it does not create another identifier. |
| [Stop.cmd](Stop.cmd) | Stops this demo only. Wait for the data-retained confirmation before exiting Docker Desktop. |
| [Reset.cmd](Reset.cmd) | Type **RESET** to archive the current environment and provision an empty database, broker and evidence store. Preserves the identity file. Close old browser profiles and log in again. |

## Manual rehearsal

1. Use the exact login URL above. The Keycloak page must use **127.0.0.1:4198**. Use a fresh browser profile per role. Enter the password and current code from Logins. Allow a new 30-second window for any step-up challenge. Never project the codes or use these accounts on other systems.
2. **b7-analyst_north** → [Intake](http://127.0.0.1:4197/ingest). Upload [TRACE-complaints.csv](../TRACE-complaints.csv) unchanged and confirm the mapping once. The [queue](http://127.0.0.1:4197/queue) should show three cases after collection. SYN-002 intentionally has no evidence or score. Check draft blocking in [Notices](http://127.0.0.1:4197/notices).
3. **b7-supervisor** → [Graph](http://127.0.0.1:4197/graph). Show the shared payment identifier for SYN-001 and SYN-003. Try the Tamil view. Review SYN-001 in the queue, examine its evidence, select the investment/trading scam classification and add synthetic review remarks before verification.
4. Return to the analyst, refresh Notices, choose cluster-a and create draft DOCX and PDF files. **b7-legal_reviewer** can review independently. Do not send anything.
5. Run Rotate once. Wait for the next poll and check [Monitoring](http://127.0.0.1:4197/monitoring) for the payment alert and reassessment. Refresh to show persistence. **b7-auditor** can inspect [Audit](http://127.0.0.1:4197/auditor). **b7-config_admin** has [Configuration](http://127.0.0.1:4197/config).
6. Stop and start to resume this exact session. Reset only when you want to replay ingestion from scratch. The [offline presentation](../../TRACE_DEMO.html) remains available without Docker.

## Storage and troubleshooting

Keep the repository, cached images, Docker containers, volumes and **%LOCALAPPDATA%\TRACE-Hackathon** on this laptop. The private folder contains passwords, OTP seeds, realm data, TLS material and the Docker inventory. Keep it out of Git, screenshots and file shares. The helper displays both factors for this lab only. A Docker administrator can access demo data.

The persistent setup reuses stopped containers, including their environment and signing keys. PostgreSQL, JetStream, Valkey, connector settings and file-backed Ceph use Docker volumes. The single-node Ceph instance has an 8 GiB sparse block file, one-day default compliance retention and a one-year lab TLS certificate. Reset archives old containers and volumes, so repeated resets consume disk. Do not prune them. This is local restart persistence, without redundancy or disaster recovery guarantees.

If startup fails, check Docker Desktop is running Linux containers, ports 4197–4199 are available and the workspace has not moved. Allow storage startup to finish before retrying. Run Health and then Start to resume a stopped service. If the inventory is missing or inconsistent, preserve the private folder and Docker data for recovery. No live third-party services or complaints are needed.
