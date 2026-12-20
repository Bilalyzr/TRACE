<!-- ============================================================
     TRACE — PROJECT HEADER
     ============================================================ -->

<div align="center">

# TRACE

**Evidence-first fraud infrastructure intelligence, correlation, and cyber patrolling platform built for law enforcement investigators and legal reviewers.**

[![Build](https://img.shields.io/github/actions/workflow/status/Bilalyzr/TRACE/ci.yml?branch=main&label=CI)](https://github.com/Bilalyzr/TRACE/actions)
[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178C6?logo=typescript&logoColor=white)](apps/web/package.json)
[![Coverage](https://img.shields.io/badge/libs%20coverage-91%25-brightgreen)](eval/reports/release_readiness_report.md)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#contributing)

[**Architecture**](#architecture) · [**Evaluation Report**](eval/reports/release_readiness_report.md) · [**ADR-001**](docs/adr/0001-trust-zone-separation.md) · [**Report Bug**](https://github.com/Bilalyzr/TRACE/issues/new?labels=bug) · [**Request Feature**](https://github.com/Bilalyzr/TRACE/issues/new?labels=enhancement)

</div>

---

## Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [Tech Stack](#tech-stack)
- [Architecture](#architecture)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Installation](#installation)
  - [Environment Variables](#environment-variables)
- [Usage](#usage)
- [Project Structure](#project-structure)
- [Testing](#testing)
- [Deployment](#deployment)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)
- [Contact](#contact)
- [Acknowledgments](#acknowledgments)

---

## Overview

### The Problem
Cyber crime units receive thousands of unstructured complaint narratives (in English, Tamil, and Tanglish) containing obfuscated URLs, mule UPI VPAs, bank accounts, crypto wallets, and legitimate brand mentions. Manual triage is slow, risks leaking victim PII into blocklists, cannot easily cluster shared fraud infrastructure, and lacks tamper-evident evidence chains for statutory takedown notices.

### The Solution
**TRACE** automates high-throughput complaint ingestion, deterministic and LLM-assisted indicator extraction with strict role attribution (`suspect` vs. `victim` vs. `impersonated_brand`), sandboxed read-only web collection in an isolated DMZ enclave, payment/kit fingerprinting, explainable YAML risk scoring, infrastructure graph clustering, human four-eyes verification, and bilingual (EN/TA) IT Act Section 79(3)(b) notice generation.

### Impact / Results
- **Deterministic extraction speed**: `3.101 ms / complaint` across `1,000` narratives (`4,667` hits, target `< 50 ms`)
- **Library test coverage (`libs/*`)**: **`91%`** (`3,218` statements, target `>= 80%`)
- **Golden dataset evaluation (`2,000` narratives)**: `100%` hallucination rejection (`4,000` probes), `0` victim→indicator leaks, `0.0` victim→suspect error rate
- **Supply-chain licence audit**: `150` installed packages checked, `0` disallowed AGPL licences
- **Frontend verification**: `9/9` Vitest unit tests and `2/2` Playwright E2E workflows passing in both English (`en`) and Tamil (`ta`)

---

## Key Features

| Feature | Description |
| --- | --- |
| **Split-Zone Trust Isolation** | Core Zone (`core-net`, `internal: true`, zero internet egress) and Collection Enclave (`enclave-net`) bridged solely via signed **NATS JetStream** messages |
| **RBAC / ABAC & Four-Eyes Governance** | Keycloak OIDC (TOTP MFA, 30-min idle timeout) + **OPA** Rego policies enforcing unit/district scoping, 6 roles, and `approver != verifier` on notice approvals |
| **Tamper-Evident Audit & WORM Evidence** | SHA-256 hash-chained `audit_event` table (`trace_audit_writer` insert/select-only DB role), content-addressed WORM store, and Ed25519-signed capture manifests |
| **High-Throughput NCRP Ingestion** | `.xlsx`/`.xls`/`.csv` batch ingestion (`python-calamine` + `polars`), SHA-256 lineage, RapidFuzz profile auto-detection, and downloadable rejection reports |
| **Multilingual Extraction & Attribution** | De-obfuscation, Tamil numeral folding, all 18 indicator types, GLiNER NER, span-grounding validator, and `pgcrypto` victim PII segregation |
| **Sandboxed Enclave Collector** | Playwright + Chromium behind `mitmproxy` hard-blocking non-GET/body requests, logging blocked beacons, and quarantining downloads for ClamAV scanning |
| **Payment, Kit & Risk Intelligence** | QR (`zxing-cpp`) & EN/TA OCR (`PaddleOCR`/Tesseract), 16 payment flags (`P01`–`P16`), kit fingerprinting (`mmh3`, `simhash`, pHash, `pgvector`), and YAML ruleset dry-run scoring |
| **Graph Clustering & Monitoring** | Typed `exact`/`weak` infrastructure edges, CDN noise suppression, incremental clustering, Cytoscape.js explorer, and 11-dimension monitoring alerts |
| **Bilingual Notices & Threat-Intel Exports** | English & Tamil Section 79(3)(b) DOCX/PDF notices (LibreOffice + `Noto Sans Tamil`), BSA 2023 certificates, and verified-only **STIX 2.1** / **MISP** / CSV / XLSX exports |
| **Analyst Review Workbench (`apps/web`)** | Evidence-first, keyboard-driven React UI (`j`/`k`/`Enter`/`a`/`m`/`b`) with complete English (`en`) and Tamil (`ta`) i18n |

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Frontend** | React 18, TypeScript (strict), Vite, Tailwind CSS, Radix UI (`shadcn/ui`), TanStack Query v5, TanStack Table v8, Cytoscape.js, `oidc-client-ts`, `react-i18next`, `openapi-typescript` |
| **Backend & Orchestration** | Python 3.12+, FastAPI (51 OpenAPI paths), SQLAlchemy 2.0 (async), Alembic, Temporal, NATS JetStream |
| **Database & Caching** | PostgreSQL 16+ (`pgvector`, `pg_trgm`, `pgcrypto`, monthly partitioning), Valkey |
| **Identity, Policy & Secrets** | Keycloak (OIDC/TOTP), Open Policy Agent (Rego), OpenBao, Traefik |
| **Collection & Analysis** | Playwright, Chromium, `mitmproxy`, ClamAV, `warcio`, `zxing-cpp`, Tesseract/PaddleOCR, `dnstwist`, `RapidFuzz`, `lingua-py`, `python-calamine`, `polars` |
| **AI & Agents** | Custom typed Pydantic v2 agent runtime (no heavy frameworks), Qwen3 8B (GGUF), BGE-M3 (`pgvector`), GLiNER |
| **Documents & Exports** | `docxtpl`, LibreOffice (`Noto Sans Tamil`), `pyHanko`, `pypdf`, `openpyxl`, `stix2`, `PyMISP` |
| **Testing & Security** | `pytest`, `Hypothesis`, `Vitest`, `Playwright`, `Locust`, `ruff`, `mypy`, `ESLint`, Semgrep CE, Bandit, Gitleaks, Trivy, Syft/Grype, OWASP ZAP, Cosign |

---

## Architecture

```mermaid
flowchart LR
    subgraph Client
        Web["React Workbench<br/>(EN / TA, Cytoscape.js)"]
    end

    subgraph CoreZone["Core Zone (core-net: internal=true, no egress)"]
        Proxy["Traefik"] --> API["FastAPI Core API<br/>(51 OpenAPI paths)"]
        API --> KC["Keycloak (OIDC/MFA)"]
        API --> OPA["Open Policy Agent<br/>(RBAC / ABAC / Four-Eyes)"]
        API --> PG[("PostgreSQL 16+<br/>pgvector / pg_trgm / pgcrypto")]
        API --> VK[("Valkey")]
        API --> TMP["Temporal Workflows"]
        TMP --> WC["worker-core<br/>(Extract / Score / Graph / Monitor)"]
    end

    Bridge[["NATS JetStream<br/>(Ed25519-signed envelopes)"]]

    subgraph Enclave["Collection Enclave (enclave-net: controlled egress)"]
        WE["worker-enclave<br/>(Playwright / Enricher)"] --> MG["mitmproxy Guard<br/>(GET-only, hard block)"]
        MG --> SR["Scam Range Lab<br/>(14 test sites)"]
        MG --> CL["ClamAV Quarantine"]
    end

    Web --> Proxy
    WC <--> Bridge
    Bridge <--> WE
```

**Key design decisions:**
- **Why split-zone isolation bridged solely by NATS JetStream?** Untrusted fraud sites must never reach case databases, victim PII, or signing keys. Enclave workers only receive minimal job envelopes (`job_id`, `url`/`domain`, `egress_profile`, `nav_budget`) and return hashed artefacts.
- **Why a thin in-house Pydantic agent runtime instead of LangChain/CrewAI?** Critical-path law-enforcement workflows require deterministic step/time budgets, OPA tool allowlist checks before every call, constrained JSON output with exactly one repair retry, and full `prompt_hash`/`model_hash` audit logging.
- **Why PostgreSQL with `pgvector` + `pg_trgm` + `pgcrypto`?** Keeps relational lineage, fuzzy lookalike search, 1024-d BGE-M3 embeddings, monthly partitioned observations/audit logs, and column-level victim PII encryption in one consistent store.

See [ADR-001: Trust Zone Separation](docs/adr/0001-trust-zone-separation.md) for full details.

---

## Getting Started

### Prerequisites

- [Python](https://www.python.org/) `>= 3.12` and [`uv`](https://docs.astral.sh/uv/)
- [Node.js](https://nodejs.org/) `>= 20.x` (tested on `v24.15.0`)
- [Docker](https://www.docker.com/) & Docker Compose v2

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/Bilalyzr/TRACE.git
cd TRACE

# 2. Configure environment variables (replace all CHANGE_ME_* values)
cp .env.example .env

# 3. Install Python workspace packages (editable libs/*)
make setup

# 4. Validate and boot Core Zone + Enclave + Scam Range
docker compose -f deploy/compose/docker-compose.yml --env-file .env config
docker compose -f deploy/compose/docker-compose.yml --env-file .env up -d --build
```

Optional Docker Compose profiles: `--profile cpu-mock`, `--profile gpu`, `--profile obs`.

Start the React Analyst Workbench (`apps/web`):

```bash
cd apps/web
npm ci
npm run dev
```

The frontend runs at `http://localhost:3000` (with `/v1` proxied to `http://localhost:8000`).

### Environment Variables

| Variable | Description | Required | Default / Placeholder |
| --- | --- | :---: | --- |
| `POSTGRES_USER` | PostgreSQL application user | Yes | `trace_app` |
| `POSTGRES_PASSWORD` | PostgreSQL password | Yes | `CHANGE_ME_POSTGRES_PASSWORD` |
| `POSTGRES_DB` | PostgreSQL database name | Yes | `trace` |
| `TRACE_AUDIT_WRITER_PASSWORD` | Restricted `audit_event` writer role password | Yes | `CHANGE_ME_AUDIT_WRITER_PASSWORD` |
| `TRACE_PII_ENCRYPTION_KEY` | Key for `pgcrypto` victim PII encryption | Yes | `CHANGE_ME_PII_ENCRYPTION_KEY_32B` |
| `NATS_ADMIN_PASSWORD` / `NATS_CORE_PASSWORD` / `NATS_ENCLAVE_PASSWORD` | Zone-scoped NATS JetStream credentials | Yes | `CHANGE_ME_*` |
| `VALKEY_PASSWORD` | Valkey cache & rate-limiter password | Yes | `CHANGE_ME_VALKEY_PASSWORD` |
| `KEYCLOAK_ADMIN` / `KEYCLOAK_ADMIN_PASSWORD` | Keycloak admin credentials | Yes | `trace-kc-admin` / `CHANGE_ME_*` |
| `OPENBAO_DEV_ROOT_TOKEN` | Local OpenBao root token | Yes | `CHANGE_ME_OPENBAO_DEV_TOKEN` |
| `TRAEFIK_HTTP_PORT` | Reverse proxy HTTP port | No | `8080` |
| `MODELS_DIR` / `QWEN3_GGUF_FILE` | Local GGUF model directory and filename (`--profile gpu`) | No | `./models` / `qwen3-8b-instruct-q4_k_m.gguf` |

> Never commit your `.env` file. Use `.env.example` as the template reference.

---

## Usage

### Run Phase 0 Smoke Check

```powershell
.\scripts\smoke-phase0.ps1
```

### Query the Review Queue / KPIs

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:8000/v1/indicators?sort_by=risk&risk_level=high&verification_status=pending"
```

### Export Verified Threat Intelligence (STIX 2.1)

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "http://localhost:8000/v1/exports?format=stix"
```

### Regenerate Typed Frontend OpenAPI Client

```bash
cd apps/web
npm run openapi:gen
```

---

## Project Structure

```text
TRACE/
├── .github/workflows/       # CI/CD, SAST/SBOM, and Cosign signing workflows
├── apps/
│   ├── api/                 # FastAPI Core API, SQLAlchemy models, Alembic, DOCX/PDF engine
│   ├── web/                 # React/TS/Vite analyst workbench, Cytoscape.js, EN/TA i18n
│   ├── worker-core/         # Temporal workflows, payment/kit analysis, monitoring
│   └── worker-enclave/      # Playwright collector, mitmproxy guard, domain enricher
├── config/                  # Mapping profiles, PSP handles, rulesets, DOCX templates, addressees
├── deploy/compose/          # Split-zone Docker Compose, Keycloak realm, NATS configs
├── docs/
│   ├── adr/                 # Architecture Decision Records (ADR-001)
│   └── model_cards/         # Model cards for extraction, classification & notice agents
├── eval/                    # 2,000-sample golden dataset, eval runner & MD/HTML reports
├── libs/                    # Editable domain libraries (domain, extract, scoring, evidence, agents, connectors, graph)
├── models/                  # Model manifest and licence metadata
├── policies/                # OPA Rego policies (authz.rego, agent_tools.rego, tests)
├── scam-range/              # Self-contained 14-site lab hosted on enclave-net
├── scripts/                 # Smoke checks, licence compliance, OWASP ZAP baseline
└── tests/
    ├── load/                # Locust load suite & extraction throughput benchmark
    └── security/            # Guardrail, integrity, safety & trust-zone isolation tests
```

---

## Testing

```bash
make lint             # ruff check + ruff format --check
make typecheck        # mypy across libs, apps, scam-range
make test             # pytest with --cov=libs --cov-fail-under=80
make eval             # 2,000-sample evaluation gate + MD/HTML reports
make security-test    # guardrail, integrity, safety & zone-isolation tests
make perf-extract     # deterministic extraction throughput benchmark
make license-check    # Python dependency licence audit
make web-verify       # ESLint, tsc --noEmit, Vitest, Vite production build
make verify-all       # full local release-readiness gate
```

Playwright E2E tests (English & Tamil workflows):

```bash
cd apps/web
npx playwright install chromium
npx playwright test
```

OPA policy unit tests:

```bash
docker run --rm -v "${PWD}/policies:/policies:ro" openpolicyagent/opa:1.0.0 test /policies -v
```

Current library coverage (`libs/*`): **`91%`** (`3,218` statements, `56 passed, 10 skipped` on host; live Postgres/OPA/LibreOffice API integration suites verified inside `trace-api-1`). See [release_readiness_report.md](eval/reports/release_readiness_report.md).

---

## Deployment

- **Local / Pilot**: Split-zone Docker Compose (`deploy/compose/docker-compose.yml`) with optional `--profile gpu`, `--profile cpu-mock`, and `--profile obs` (Prometheus, Loki, Grafana, Langfuse, OTEL collector).
- **CI/CD & Supply Chain**: `.github/workflows/ci.yml` runs lint, typecheck, coverage, evaluation, Gitleaks, Semgrep CE, Bandit, Syft CycloneDX SBOM, Trivy, and Grype on PRs and pushes to `main`. Tag pushes (`v*`) trigger `.github/workflows/sign-and-release.yml` for keyless Cosign image signing.
- **DAST**: Run `.\scripts\zap-baseline.ps1` to execute an OWASP ZAP baseline scan against `apps/api`.

---

## Roadmap

- [x] **Phase 0**: Monorepo scaffold, split-zone Docker Compose & 14-site Scam Range
- [x] **Phase 1**: Domain models, PostgreSQL schema (17 tables), Keycloak/OPA RBAC & hash-chained audit
- [x] **Phase 2**: NCRP batch ingestion, deterministic extractors (18 types), registry & lookalike engine
- [x] **Phase 3**: Thin Pydantic agent runtime, model/prompt registry & role attribution
- [x] **Phase 4**: Sandboxed enclave collector, `mitmproxy` guard, WORM evidence, navigation agent & enrichment
- [x] **Phase 5**: Payment intel, kit fingerprinting, classification agent & YAML risk scoring engine
- [x] **Phase 6**: Infrastructure correlation graph, Temporal workflows & continuous monitoring
- [x] **Phase 7**: Human verification API, EN/TA Section 79(3)(b) DOCX/PDF notices, STIX/MISP exports & config versioning
- [x] **Phase 8**: React/TS analyst workbench, Cytoscape.js graph explorer & bilingual EN/TA UI
- [x] **Phase 9**: 2,000-sample eval suite, security/integrity/zone tests, Locust load suite & CI/CD security pipeline
- [ ] Pilot fine-tuning to push Fraud Classification Macro-F1 ≥ `0.85` on annotated real-world narratives
- [ ] Production Ceph RGW S3 Object Lock backend for WORM evidence store

See [open issues](https://github.com/Bilalyzr/TRACE/issues) for upcoming enhancements.

---

## Contributing

Contributions are welcome! Here's how:

1. Fork the project
2. Create your feature branch: `git checkout -b feature/amazing-feature`
3. Commit your changes following [Conventional Commits](https://www.conventionalcommits.org/): `git commit -m "feat: add amazing feature"`
4. Run `make verify-all` to confirm all quality and security gates pass
5. Push to your branch and open a Pull Request

---

## License

License file not yet published in this repository. All bundled Python runtime dependencies pass the repository licence-compliance check ([check-licenses.py](scripts/check-licenses.py): `0` disallowed AGPL packages).

---

## Contact

**Bilalyzr** — Project Maintainer

Project Link: [https://github.com/Bilalyzr/TRACE](https://github.com/Bilalyzr/TRACE)

---

## Acknowledgments

- [FastAPI](https://fastapi.tiangolo.com/), [Temporal](https://temporal.io/), [NATS JetStream](https://nats.io/), and [Open Policy Agent](https://www.openpolicyagent.org/)
- [Cytoscape.js](https://js.cytoscape.org/), [TanStack](https://tanstack.com/), and [Google Noto Fonts](https://fonts.google.com/noto) (`Noto Sans` & `Noto Sans Tamil`)
- [Playwright](https://playwright.dev/), [mitmproxy](https://mitmproxy.org/), and [ClamAV](https://www.clamav.net/)

<div align="center">

**If you found this useful, consider giving it a star!**

</div>
