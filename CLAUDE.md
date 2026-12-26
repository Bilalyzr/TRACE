# TRACE — Developer & Compliance Notes

## Victim PII handling — bulk vs. attribution path

TRACE intentionally enforces two distinct boundaries for victim-attributed identifiers across ingestion and attribution:

- **Bulk ingest (`B(a)` path, `prepare_ingest_batch`)**: Candidate suspect indicators are extracted from `suspect_details` columns (only promoted from narrative when the suspect column is absent/empty and strictly limited to infrastructure/payment types). Narrative mentions that would classify as `victim` when `suspect_details` is present are intentionally excluded from `extracted_indicators` and are **not** automatically written to `victim_pii_payload` by the bulk path. This is by design — narrative victim identifiers require explicit attribution via `POST /v1/complaints/{id}/attribute`.
- **Attribution path (`B(b)` LLM path, `ExtractionAttributionAgent`)**: `ExtractionAttributionAgent` classifies narrative mentions as `victim`, `suspect`, `impersonated_brand`, `platform_reference`, or `unknown` with strict span-grounding (`EXT-5`). Victim-classified mentions are stored with `is_victim_pii=True` and `promote_to_indicator=False` (`Mention` encrypted via `pgcrypto`) — they never reach the `Indicator` registry table (`EXT-7`).
- **Consequence for tests**:
  - `test_in02_bulk_path_victim_excluded` (`apps/worker-core/tests/test_compliance_suite.py`) verifies the bulk ingest exclusion.
  - `test_in02_victim_mention_never_promoted_to_suspect` (`apps/api/tests/test_phase7_verification_notices_exports.py`) verifies the attribution path segregation.
