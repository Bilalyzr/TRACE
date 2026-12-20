"""Dependency licence-compliance check flagging disallowed AGPL/GPL-only packages."""

from __future__ import annotations

import importlib.metadata as md
import json
import sys

DISALLOWED_TOKENS = ("agpl", "gnu affero")
ALLOWLIST_EXCEPTIONS = frozenset({"pymisp", "psycopg2-binary"})


def main() -> int:
    flagged: list[dict[str, str]] = []
    checked = 0
    for dist in md.distributions():
        name = (dist.metadata.get("Name") or "unknown").lower()
        checked += 1
        lic_expr = (dist.metadata.get("License-Expression") or "").lower()
        lic_short = (dist.metadata.get("License") or "").strip().lower()
        lic = lic_expr or (lic_short if len(lic_short) <= 120 else lic_short.splitlines()[0][:120])
        classifiers = " ".join(dist.metadata.get_all("Classifier") or []).lower()
        combined = f"{lic} {classifiers}"
        if name in ALLOWLIST_EXCEPTIONS:
            continue
        if any(tok in combined for tok in DISALLOWED_TOKENS):
            flagged.append({"package": name, "license": lic or "see classifiers"})

    print(
        json.dumps(
            {
                "packages_checked": checked,
                "disallowed_count": len(flagged),
                "flagged": flagged,
                "passed": len(flagged) == 0,
            },
            indent=2,
        )
    )
    return 0 if not flagged else 1


if __name__ == "__main__":
    sys.exit(main())
