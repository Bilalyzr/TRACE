import pytest
from scripts.check_state_placement import PG, check


def pod(node, **labels):
    return {
        "metadata": {"labels": labels},
        "spec": {"nodeName": node},
        "status": {"conditions": [{"type": "Ready", "status": "True"}]},
    }


def test_placement_requires_distinct_ready_zones():
    pods = [pod(n, app="api") for n in "abc"]
    nodes = {"a": "east", "b": "east", "c": "west"}
    check(nodes, pods, ["api"])
    pods[2]["status"]["conditions"][0]["status"] = "False"
    with pytest.raises(ValueError, match="api"):
        check(nodes, pods, ["api"])


def test_database_requires_three_live_zones():
    pods = [pod(n, **{PG + "cluster": "trace-db", PG + "instance-set": "data"}) for n in "abc"]
    nodes = {n: n for n in "abc"}
    check(nodes, pods, ["trace-db"])
    pods[0]["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
    with pytest.raises(ValueError, match="trace-db"):
        check(nodes, pods, ["trace-db"])
