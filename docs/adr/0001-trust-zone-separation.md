# ADR-001: Split-Zone Trust Boundary (Core Zone vs. Collection Enclave)

- **Status**: Accepted
- **Date**: 2026-12-20
- **Decision Makers**: TRACE Platform Engineering (TN Cyber Crime Wing FRD)

## Context

TRACE ingests cybercrime complaints containing sensitive victim Personally Identifiable Information (PII) alongside hostile external URLs, phishing kits, malicious APK downloaders, and cloaked fraud infrastructure. Running headless browsers, DNS/RDAP resolvers, or malware-scanning tools in the same trust zone as victim databases, authentication servers, or LLM/evidence stores creates two unacceptable risks:

1. **Outbound Victim PII Leakage**: A compromised or misconfigured collector could exfiltrate victim PII (names, phone numbers, Aadhaar/PAN, bank details) to attacker-controlled servers or external threat-intelligence APIs.
2. **Inbound Lateral Movement**: A malicious payload rendered inside Playwright/Chromium (browser 0-day, hostile redirect, auto-submitting form, malicious download) could pivot into the Core Zone database, Keycloak, OpenBao, or WORM evidence store.

## Decision

TRACE enforces strict **Two-Zone Network and Data Separation**, bridged **only** by **NATS JetStream** with strict subject-level authorization and Ed25519-signed, schema-validated payloads.

### 1. Core Zone (`core-net` — `internal: true`, Zero Internet Egress)

- **Hosted Services**: `traefik`, `api`, `worker-core`, `postgres` (with `pgvector`, `pg_trgm`, `pgcrypto`), `temporal`, `temporal-ui`, `valkey`, `keycloak`, `opa`, `openbao`, `llama-server`, `tei`, WORM Evidence Store, and observability stack (`otel-collector`, `prometheus`, `loki`, `grafana`, `langfuse`).
- **Network Policy**: `core-net` is declared `internal: true` in Docker Compose (and backed by `NetworkPolicy` default-deny egress in Kubernetes). Core Zone containers have **zero direct internet egress** and **zero direct IP connectivity** to `enclave-net` or `scam-range`.
- **Data Governance**: Victim-attributed PII is encrypted (`pgcrypto` / envelope encryption via OpenBao), role-gated by OPA (`REQ-RBAC-3` four-eyes separation for indicator verification vs. notice approval), and **never** crosses into `enclave-net`.

### 2. Collection Enclave (`enclave-net` — Controlled Egress DMZ)

- **Hosted Services**: Disposable Playwright/Chromium collectors (isolated with gVisor `runsc` in production), `mitmproxy-guard`, `worker-enclave` enrichers (RDAP/WHOIS, DNS, ASN, TLS/CT, TI connectors), `clamav` quarantine scanner, and the self-hosted `scam-range` lab target during testing.
- **Dual-Layer Egress Block**: Outbound HTTP requests containing bodies (`POST`, `PUT`, `PATCH`) and form submissions are blocked at **both** the browser layer (Playwright request interception) and the proxy layer (`mitmproxy-guard`). Active interaction (typing credentials, submitting forms, initiating payments, bypassing CAPTCHAs) is strictly prohibited.
- **Quarantine**: Downloaded artifacts are routed through `clamav` (+ YARA in core/quarantine pipelines) before any metadata or artifact enters Core Zone WORM storage.

### 3. Inter-Zone Bridge (NATS JetStream Only)

- **Single Bridge**: Only the `nats` container attaches to both `core-net` and `enclave-net`.
- **Strict Subject-Level Authorization**:
  - `core_worker` identity: may **publish** only to `collect.request` and `enrich.request`; may **subscribe** only to `collect.result` and `enrich.result` (plus scoped JetStream API/ACK subjects).
  - `enclave_worker` identity: may **subscribe** only to `collect.request` and `enrich.request`; may **publish** only to `collect.result` and `enrich.result`.
- **Payload Invariant**: `CollectRequest` and `EnrichRequest` schemas (`libs/trace_domain`) forbid extra fields (`extra="forbid"`) and carry **only** target URL/domain strings and benign collection profile parameters—never victim PII or case narratives.
- **Cryptographic Integrity**: Every cross-zone message and evidence bundle is signed with Ed25519 and SHA-256 hashed (`libs/trace_evidence`).

## Consequences

- **Positive**: Blast radius of a compromised browser/collector is confined to ephemeral enclave containers with no access to victim PII, credentials, or Core Zone state. Victim PII exfiltration via outbound enrichment/collection requests is structurally impossible.
- **Trade-off**: Operational overhead of running NATS JetStream with dual-network ACLs, Ed25519 key rotation via OpenBao, and dual-zone deployment manifests. This complexity is accepted as mandatory for law-enforcement intelligence handling.
