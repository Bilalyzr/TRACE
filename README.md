# TRACE — Fraud Infrastructure Intelligence Platform

Monorepo for **TRACE** (TN Cyber Crime Wing FRD), enforcing split-zone isolation between the Core Zone (`core-net`, zero internet egress) and Collection Enclave (`enclave-net`, controlled egress DMZ), bridged solely via NATS JetStream.

## Quick Start

1. Copy `.env.example` to `.env` and replace all `CHANGE_ME_*` placeholders.
2. Validate Docker Compose configuration:
   ```bash
   docker compose -f deploy/compose/docker-compose.yml --env-file .env config
   ```
3. Boot Core Zone + Collection Enclave + Scam Range:
   ```bash
   docker compose -f deploy/compose/docker-compose.yml --env-file .env up -d --build
   ```
   Optional profiles: `--profile cpu-mock`, `--profile gpu`, `--profile obs`.
4. Run Phase 0 smoke checks:
   ```powershell
   .\scripts\smoke-phase0.ps1
   ```
5. Run Python workspace checks (requires `uv` + Python 3.12+):
   ```bash
   make setup
   make lint
   make typecheck
   make test
   ```

See [ADR-001](docs/adr/0001-trust-zone-separation.md) for trust-zone boundary details.
