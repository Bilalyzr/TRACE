"""Compare three read-only JSON Lines exports without emitting audit payloads."""

import argparse
import json
from pathlib import Path

from scripts.b4_recovery_drill import reconcile


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate field")
    return result


def events(path):
    with path.open(encoding="utf-8") as source:
        for line in source:
            row = json.loads(line, object_pairs_hook=unique_fields)
            if not isinstance(row, dict) or not isinstance(row.get("details"), dict):
                raise ValueError("Invalid event")
            for field in ("id", "actor", "action", "object_ref", "ts", "hash", "prev_hash"):
                if not isinstance(row.get(field), str) or not row[field]:
                    raise ValueError("Missing event field")
            json.dumps(row, allow_nan=False)
            yield row


def compare(retained, restored, after):
    if retained.samefile(restored) or retained.samefile(after) or restored.samefile(after):
        raise ValueError("Separate exports required")
    original = reconcile(events(retained))
    baseline = reconcile(events(restored), original)
    final = reconcile(events(after), original, appended=True)
    return {
        "retained": original,
        "restored": baseline,
        "after_append": final,
        "original_prefix_preserved": True,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("retained", "restored", "after"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args(argv)
    try:
        result = compare(args.retained, args.restored, args.after)
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
        parser.exit(1, "B4 comparison failed. Check export format, chain and original history.\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
