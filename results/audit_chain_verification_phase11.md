# Phase 11 (11.6 / P0.6) Audit-Chain Verification & B4 Disposable Recovery Drill

- **Executed UTC**: `2026-12-28T14:13:33Z`
- **Environment**: Disposable `trace-step0-disposable` stack (isolated `disp-core-net`; operational `trace-*` containers untouched).
- **Preserved Evidence**: `results/audit_chain_evidence_2026-12-25.json` (read-only, SHA-256 `0b99e5f565de10828fdeaae2fb7bd89d2855b95b27191ac17f5881c277158086`).

## 1. D-F05 Audit-Chain Repair — Independent Verification (Disposable Copy)
- Loaded `31` rows verbatim from `results/audit_chain_evidence_2026-12-25.json` into a fresh disposable PostgreSQL database (`0010_bind_capture_refs`).
- **Before repair**: `valid=false`, `first_broken_seq=5` (`action='tampered_by_rogue'`).
- **Repair applied on disposable copy** (`action='tampered_by_rogue'` → `'indicator:extract'`, matching `scripts/repair_audit_chain.py`).
- **After repair**: `valid=true`, `checked_count=31`, `latest_hash=e4ab811ebc1c37808668b9f0c2e13ed11a76843f8265f416094542caf8e896e3`.
- Verified all other rows (`seq_no` `1–4`, `6–31`) preserved identical `action`, `prev_hash`, and `hash` values bit-for-bit.
- **Operational pilot note**: Applying `scripts/repair_audit_chain.py` with `APPLY=1` on the operational pilot DB remains an operator-controlled step; Phase 11 did not mutate running `trace-*` operational data.

## 2. B4 Disposable Backup & Restore Drill (`pg_dump` / `pg_restore` + Evidence Volume)
- **Dump size**: `108596` bytes (`pg_dump -Fc` → `pg_restore --no-owner`, preserving role ACLs).
- **RPO**: `6.228s` (target `≤ 900s`) — **PASS**
- **RTO**: `23.96s` (target `≤ 14,400s`) — **PASS**
- **DB-to-object SHA-256 reconciliation**: `3` objects verified (desktop screenshot PNG, signed Ed25519 manifest JSON, PDF draft).
- **Encrypted victim PII (`pgcrypto`)**: decrypted cleanly post-restore (`pii_decrypt_ok=true`).
- **Explicit `0010` capture binding FK**: `verification.capture_id` reconciled post-restore (`verification_capture_fk_ok=true`).
- **Audit chain integrity post-restore**: `audit_chain_valid=true`.
- **`trace_audit_writer` append-only post-restore**: post-restore append succeeded; `UPDATE audit_event` denied (`writer_update_denied=true`).
- **OPA RBAC & four-eyes post-restore**: `config_admin` → `evidence:read` denied (`false`); self-approval `notice:approve` denied (`false`).

## 3. Historical Recollection `403` Investigation (`docs/phase10_b4.md`)
- Audited `OPAClient.check_allow` (`apps/api/src/trace_api/auth/opa.py`): the client previously enforced a `3.0s` per-request timeout on a fresh `httpx.AsyncClient` and silently converted any `httpx.HTTPError` (including transient timeouts under heavy parallel pytest load) into `False` (`403 OPA policy denied`).
- Hardened timeout to `5.0s` with explicit warning logging (`OPA fail-closed denial action=... user=... err=...`) while keeping strict fail-closed semantics. Verified in live disposable integration tests against `opa:8181`.
