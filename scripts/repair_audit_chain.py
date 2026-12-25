#!/usr/bin/env python
"""Repair a leaked synthetic audit-chain tamper in the TRACE pilot DB.

Context
-------
`tests/test_audit_integrity.py` deliberately plants a tamper on one audit_event
row (rewrites its `action` to 'tampered_by_rogue') to prove that chain
verification detects tampering. That synthetic row leaked into the pilot
database, so "Verify Hash Chain" permanently reports a break at that sequence.
The verification feature is working correctly — it is catching a planted,
synthetic tamper, not a real breach.

Why a simple revert is a correct repair
---------------------------------------
The fixture changed ONLY the `action` column and left the stored `hash`
untouched. The stored hash was therefore computed from the row's *original*
content (action='indicator:extract', matching its synthetic siblings). Restoring
`action` to that original value makes the row's content match its stored hash
again, so the whole chain verifies — no re-chaining of later rows is needed and
no real event content is rewritten.

Evidence of the broken state is preserved in
results/audit_chain_evidence_2026-12-25.json (full row dump) before any change.

Usage (run inside the api container, which can reach Postgres)
-------------------------------------------------------------
  # dry-run (default) — shows the current verify result and what would change:
  docker compose -f deploy/compose/docker-compose.yml \
    -f deploy/compose/docker-compose.override.yml \
    exec -T api python - < scripts/repair_audit_chain.py

  # apply the repair and re-verify:
  docker compose -f deploy/compose/docker-compose.yml \
    -f deploy/compose/docker-compose.override.yml \
    exec -T -e APPLY=1 api python - < scripts/repair_audit_chain.py
"""

from __future__ import annotations

import asyncio
import os

from sqlalchemy import select, text
from trace_api.audit import AuditService
from trace_api.db import get_app_sessionmaker
from trace_api.db.models import AuditEvent

TAMPER_ACTION = "tampered_by_rogue"
ORIGINAL_ACTION = "indicator:extract"


async def main() -> None:
    apply = os.environ.get("APPLY") == "1"
    sm = get_app_sessionmaker()
    async with sm() as session:
        before = await AuditService.verify_chain(session)
        print(
            f"[before] valid={before.valid} checked={before.checked_count} "
            f"first_broken_seq={before.first_broken_seq}"
        )
        if before.reason:
            print(f"[before] reason={before.reason}")

        rows = (
            await session.execute(
                select(AuditEvent.seq_no, AuditEvent.id)
                .where(AuditEvent.action == TAMPER_ACTION)
                .order_by(AuditEvent.seq_no)
            )
        ).all()
        print(
            f"[plan] {len(rows)} synthetic tamper row(s) to restore "
            f"(action '{TAMPER_ACTION}' -> '{ORIGINAL_ACTION}'): "
            + (", ".join(f"seq={r.seq_no}" for r in rows) or "none")
        )

        if not rows:
            print("[done] no tampered rows found — nothing to repair.")
            return
        if not apply:
            print("[dry-run] re-run with APPLY=1 to revert the action and restore the chain.")
            return

        await session.execute(
            text("UPDATE audit_event SET action = :orig WHERE action = :tamper"),
            {"orig": ORIGINAL_ACTION, "tamper": TAMPER_ACTION},
        )
        await session.commit()

        after = await AuditService.verify_chain(session)
        print(
            f"[after] valid={after.valid} checked={after.checked_count} "
            f"first_broken_seq={after.first_broken_seq}"
        )
        if not after.valid:
            raise SystemExit(
                "Chain still invalid after revert — a hash-level tamper may exist; investigate."
            )
        print("[done] audit chain repaired and re-verified VALID.")


if __name__ == "__main__":
    asyncio.run(main())
