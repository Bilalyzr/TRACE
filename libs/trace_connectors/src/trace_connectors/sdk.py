"""Connector Plug-in SDK via Python entry_points (TI-1, TI-5, TI-6, CFG-3)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from importlib.metadata import entry_points
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from trace_domain import AdmiraltyGrade, IndicatorType


class ConnectorMetadata(BaseModel):
    """Declarative metadata required from every TI / enrichment connector."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    connector_type: Literal["feed", "lookup"]
    refresh_schedule: str
    licence_note: str
    admiralty_grade: AdmiraltyGrade
    enabled: bool = False  # TI-1: disabled by default unless explicitly enabled


class ConnectorObservation(BaseModel):
    """Observation emitted by a connector.

    TI-5 guardrail: blacklist hits are observations only and NEVER auto-confirm fraud.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_name: str
    indicator_type: IndicatorType
    indicator_value: str
    matched: bool
    admiralty_grade: AdmiraltyGrade
    auto_confirmed: Literal[False] = False
    details: dict[str, Any] = Field(default_factory=dict)


class BaseConnector(ABC):
    """Base interface implemented by all TRACE TI connectors."""

    metadata: ConnectorMetadata

    def is_enabled(self, enabled_overrides: dict[str, bool] | None = None) -> bool:
        if enabled_overrides and self.metadata.name in enabled_overrides:
            return enabled_overrides[self.metadata.name]
        return self.metadata.enabled

    @abstractmethod
    async def lookup(self, indicator_type: IndicatorType, value: str) -> ConnectorObservation: ...


def discover_connectors() -> dict[str, BaseConnector]:
    """Discover registered TI connector plugins via Python entry_points."""
    eps = entry_points(group="trace.connectors")
    loaded: dict[str, BaseConnector] = {}
    for ep in eps:
        cls = ep.load()
        instance: BaseConnector = cls()
        loaded[instance.metadata.name] = instance
    return loaded
