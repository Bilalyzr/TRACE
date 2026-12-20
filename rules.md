# TRACE — Master Engineering & Safety Context

You are building **TRACE** (Fraud Infrastructure Intelligence Platform) for Cyber Patrolling & Digital Intelligence (TN Cyber Crime Wing FRD). Strictly follow every architectural boundary, safety guardrail, and coding standard below across all phases.

## 1. Non-Negotiable Safety & Legal Guardrails
- **Zero Active Interaction**: Never initiate financial transactions, submit forms, enter credentials, type into payment fields, or bypass CAPTCHAs.
- **Dual-Layer Egress Block**: Block all outbound HTTP requests with bodies (`POST`, `PUT`, `PATCH`) and form submissions at BOTH the browser (Playwright) and proxy (`mitmproxy`) layers.
- **Zero Autonomous Enforcement**: Every AI classification, flag, and notice is a recommendation. Humans must verify classifications before notice generation. Notices are NEVER sent automatically—only exported as DOCX/PDF drafts.
- **Four-Eyes Approval**: One user can NEVER both verify an indicator/assessment and approve its notice (`REQ-RBAC-3`).
- **Whitelist Safety**: Whitelisted/benign domains can NEVER reach notice generation without an explicit human override; whitelist + any flag forces "Whitelist conflict, mandatory review".
- **Strict Victim PII Isolation**: Victim-attributed identifiers are stored as encrypted, role-gated PII in the Core Zone only. They are NEVER promoted to fraud indicators and NEVER sent to the Collection Enclave or external services. Enclave jobs (`collect.request`, `enrich.request`) carry ONLY URL/domain strings.
- **No Auto-Training**: Never automatically train or fine-tune models on case data.

## 2. Trust Zone Architecture
- **Core Zone (LAN only, zero internet)**: Traefik → FastAPI → OPA; Keycloak, PostgreSQL 16+ (`pgvector`, `pg_trgm`, `pgcrypto`), Temporal, Valkey, OpenBao, Content-Addressed WORM Evidence Store; Core Workers (`worker-core`); Local Inference (`llama.cpp` MVP / `vLLM` prod, Qwen3 8B+, Qwen-VL, TEI BGE-M3, GLiNER, PaddleOCR, `zxing-cpp`); Observability (OTel, Prometheus, Loki, Grafana, Tempo, Langfuse).
- **Inter-Zone Bridge**: NATS JetStream with one-way subject policies (`collect.request`, `collect.result`, `enrich.request`, `enrich.result`). All messages are Ed25519-signed and Pydantic schema-validated.
- **Collection Enclave (DMZ, controlled egress)**: Disposable Playwright/Chromium workers in gVisor (`runsc`) → `mitmproxy` body-blocking guard; Enricher workers (RDAP/WHOIS, DNS, ASN, TLS/CT, TI connectors); Quarantine scanner (ClamAV service + YARA).

## 3. Repository Layout (Monorepo)
```text
trace/
├─ apps/
│  ├─ api/                 # FastAPI + Pydantic v2 + SQLAlchemy 2 + Alembic
│  ├─ web/                 # React + TS + Vite + TanStack + shadcn/ui + react-i18next + Cytoscape.js
│  ├─ worker-core/         # Temporal workers (ingest, extract, assess, cluster, notice, monitor)
│  └─ worker-enclave/      # NATS/Temporal collector + enricher workers
├─ libs/
│  ├─ trace_domain/        # Shared Pydantic models, enums, schemas
│  ├─ trace_extract/       # Text normalisers, regex extractors, validators
│  ├─ trace_scoring/       # YAML rule DSL, scoring engine, calibration
│  ├─ trace_agents/        # Thin in-house Pydantic agent runtime, tools, OPA checks, prompts
│  ├─ trace_evidence/      # SHA-256 hashing, Ed25519 manifests, WARC, WORM store
│  ├─ trace_connectors/    # Plug-in SDK (Python entry points) + TI/enrichment connectors
│  └─ trace_graph/         # Exact/weak edges, CDN noise control, incremental clustering
├─ config/                 # rulesets/, templates/, whitelists/, psp_handles.yaml, categories.yaml
├─ policies/               # OPA Rego policies (RBAC/ABAC + agent tool allowlists)
├─ models/                 # Model manifests (name, version, sha256, licence)
├─ eval/                   # Synthetic + annotated datasets, pytest/promptfoo eval harness
├─ scam-range/             # 12+ self-hosted lab fraud sites for safe testing
├─ deploy/                 # compose/, helm/, tofu/
└─ docs/                   # ADRs, runbooks, OpenAPI specs, model cards