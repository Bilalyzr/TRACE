# Audit "Verify Hash Chain" failure at seq #5 — finding & remediation

**Date:** 2026-12-25 · **Environment:** local pilot stack (`trace` DB) · **Status:** benign, remediation prepared

## What was reported
"Verify Hash Chain" reports an integrity failure. The UI shows: *5 events checked,
first broken sequence #5*.

## Root cause (not a breach — a leaked test fixture)
`audit_event` seq #5 had its `action` column set to **`tampered_by_rogue`**. That
exact string exists in the codebase in only one place:
`apps/api/tests/test_audit_integrity.py:156`, where the tamper-detection test
deliberately rewrites seq #5 to prove the chain detects tampering.

Rows 1–10 are synthetic `indicator:extract` events (3 cycling analysts, planted
tamper at #5) dated 2026-12-20; rows 11–31 are this session's real actions
(exports, verifications, acks). The synthetic tamper from the test leaked into
the pilot DB during the Dec-20 bring-up and was never cleaned up.

**The verification feature is working correctly** — it is catching a planted,
synthetic tamper. The chain's prev_hash linkage is intact; only seq #5's stored
hash disagrees with its (mutated) content, which is exactly how the detector is
supposed to fire.

Recurrence is already prevented in current code: the destructive test is guarded
by `pytestmark = pytest.mark.usefixtures("isolated_database")`
(`apps/api/tests/test_audit_integrity.py:20`), which refuses to run unless both
DB URLs end in `_test` (see `apps/api/tests/conftest.py`).

## Evidence preserved
Full pre-repair dump of all `audit_event` rows (seq, id, ts, actor, action,
object_ref, prev_hash, hash, details):
`results/audit_chain_evidence_2026-12-25.json`.

## Remediation (prepared, not yet applied)
The fixture changed only `action` and left the stored `hash` intact, so the
stored hash still corresponds to the *original* content
(`action='indicator:extract'`). Reverting the action to that value makes the row
validate again with **no re-chaining and no rewrite of any real event**.

Run (dry-run first, then apply) — see header of `scripts/repair_audit_chain.py`:

    docker compose -f deploy/compose/docker-compose.yml \
      -f deploy/compose/docker-compose.override.yml \
      exec -T api python - < scripts/repair_audit_chain.py            # dry-run

    docker compose -f deploy/compose/docker-compose.yml \
      -f deploy/compose/docker-compose.override.yml \
      exec -T -e APPLY=1 api python - < scripts/repair_audit_chain.py # apply + re-verify

The script prints the verify result before and after and fails loudly if the
chain does not become valid. Because evidence is preserved above, the broken demo
state can be reproduced later if ever needed.
