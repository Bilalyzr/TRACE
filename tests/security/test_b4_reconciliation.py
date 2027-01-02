"""Offline controls for the independent B4 history comparison."""

import hashlib
import json

import pytest
from scripts.b4_compare import main
from scripts.b4_recovery_drill import reconcile


@pytest.fixture
def exports(tmp_path):
    paths = [tmp_path / name for name in ("retained", "restored", "after")]
    for path, size in zip(paths, (2, 2, 3), strict=True):
        path.write_text("".join(json.dumps(r) + "\n" for r in events()[:size]), encoding="utf-8")
    return paths


def test_offline_comparison(exports, capsys):
    before = [p.read_bytes() for p in exports]
    main(list(map(str, exports)))
    output = capsys.readouterr().out
    result = json.loads(output)
    assert result["retained"] == result["restored"] == reconcile(events()[:2])
    assert result["after_append"] == reconcile(events())
    assert "synthetic" not in output
    assert [p.read_bytes() for p in exports] == before


@pytest.mark.parametrize(
    "fault",
    [
        "same",
        "empty",
        "duplicate",
        "untrusted-id",
        "missing-id",
        "no-append",
        "bad-json",
        "extra",
        "changed-prefix",
        "naive",
        "nonfinite",
    ],
)
def test_offline_rejects_invalid_exports(exports, fault, capsys):
    retained, restored, after = exports
    if fault == "same":
        exports[1] = retained
    elif fault == "empty":
        retained.write_bytes(b"")
    elif fault == "duplicate":
        after.write_bytes(after.read_bytes().replace(b"{", b'{"id":"private-marker",', 1))
    elif fault == "no-append":
        after.write_bytes(retained.read_bytes())
    elif fault == "extra":
        restored.write_bytes(after.read_bytes())
    elif fault == "bad-json":
        after.write_bytes(b"private-marker")
    else:
        for path in [after] if fault == "changed-prefix" else [restored]:
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            if fault == "missing-id":
                del rows[0]["id"]
            elif fault == "naive":
                rows[0]["ts"] = rows[0]["ts"].split("+")[0]
            elif fault == "nonfinite":
                rows[0]["details"]["n"] = float("nan")
            else:
                rows[0]["id"] = "private-marker"
            path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    with pytest.raises(SystemExit) as exc:
        main(list(map(str, exports)))
    output = capsys.readouterr()
    assert exc.value.code == 1 and not output.out and "private-marker" not in output.err


def test_independent_tip_required():
    anchor = reconcile(events())
    with pytest.raises(ValueError, match="prefix"):
        reconcile(events(), dict(anchor, tip="0" * 64))


def events():
    rows = []
    previous = "0" * 64
    for seq in (1, 3, 5):
        data = {
            "ts": "2026-01-02T03:04:05.000000+00:00",
            "actor": "synthetic",
            "action": "review",
            "object_ref": str(seq),
            "details": {"label": "சோதனை"},
        }
        encoded = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        tip = hashlib.sha256((previous + encoded).encode()).hexdigest()
        rows.append(dict(data, id=str(seq), seq_no=seq, prev_hash=previous, hash=tip))
        previous = tip
    return rows


def test_reconcile_preserves_prefix_and_allows_sequence_gaps():
    rows = events()
    anchor = reconcile(rows[:2])
    assert reconcile(rows[:2], anchor) == anchor
    assert reconcile(rows, anchor, appended=True)["tip"] == rows[-1]["hash"]
    with pytest.raises(ValueError, match="length"):
        reconcile(rows, anchor)
    with pytest.raises(ValueError, match="length"):
        reconcile(rows[:2], anchor, appended=True)
    with pytest.raises(ValueError, match="truncated"):
        reconcile(rows[:1], anchor)


@pytest.mark.parametrize(
    "field,value",
    [
        ("seq_no", 1),
        ("seq_no", 4),
        ("id", "changed"),
        ("prev_hash", "0" * 64),
        ("hash", "0" * 64),
        ("action", "changed"),
        ("details", {}),
    ],
)
def test_reconcile_rejects_changed_history(field, value):
    rows = events()
    anchor = reconcile(rows)
    rows[1][field] = value
    with pytest.raises(ValueError):
        reconcile(rows, anchor)
