"""Async SQLAlchemy engines and session factories for Core API and audit writer."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from functools import lru_cache

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from trace_api.config import get_settings


def _engine_kwargs() -> dict[str, object]:
    if os.environ.get("TRACE_RUN_INTEGRATION_TESTS") == "1":
        return {"poolclass": NullPool}
    return {"pool_pre_ping": True}


@lru_cache(maxsize=1)
def get_app_engine() -> AsyncEngine:
    return create_async_engine(get_settings().database_url, **_engine_kwargs())


@lru_cache(maxsize=1)
def get_audit_engine() -> AsyncEngine:
    return create_async_engine(get_settings().audit_database_url, **_engine_kwargs())


@lru_cache(maxsize=1)
def get_app_sessionmaker() -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(get_app_engine(), expire_on_commit=False)


@lru_cache(maxsize=1)
def get_audit_sessionmaker() -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(get_audit_engine(), expire_on_commit=False)


async def get_db_session() -> AsyncIterator[AsyncSession]:
    session_factory = get_app_sessionmaker()
    async with session_factory() as session:
        yield session
