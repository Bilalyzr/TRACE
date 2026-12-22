"""Prevent destructive integration fixtures from touching operational data."""

import os
from urllib.parse import urlsplit

import pytest


@pytest.fixture
def isolated_database() -> None:
    targets = [
        urlsplit(os.environ.get(name, ""))
        for name in ("TRACE_DATABASE_URL", "TRACE_AUDIT_DATABASE_URL")
    ]
    if (
        not all(t.path.endswith("_test") for t in targets)
        or len({(t.hostname, t.port, t.path) for t in targets}) != 1
    ):
        pytest.fail(
            "Set TRACE_DATABASE_URL and TRACE_AUDIT_DATABASE_URL to one disposable *_test database"
        )
