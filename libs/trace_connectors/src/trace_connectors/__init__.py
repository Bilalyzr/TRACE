"""TRACE connector plug-in SDK and TI/enrichment connectors."""

from trace_connectors.builtin import (
    InternalCCWConnector,
    OpenPhishConnector,
    PassiveDNSStubConnector,
    PhishTankStubConnector,
    SpamhausStubConnector,
    ThreatFoxConnector,
    URLhausConnector,
    WebRiskStubConnector,
)
from trace_connectors.mock_blacklist import MockBlacklistConnector
from trace_connectors.mock_domain import MockDomainConnector
from trace_connectors.sdk import (
    BaseConnector,
    ConnectorMetadata,
    ConnectorObservation,
    discover_connectors,
)

__version__ = "0.1.0"

__all__ = [
    "BaseConnector",
    "ConnectorMetadata",
    "ConnectorObservation",
    "InternalCCWConnector",
    "MockBlacklistConnector",
    "MockDomainConnector",
    "OpenPhishConnector",
    "PassiveDNSStubConnector",
    "PhishTankStubConnector",
    "SpamhausStubConnector",
    "ThreatFoxConnector",
    "URLhausConnector",
    "WebRiskStubConnector",
    "__version__",
    "discover_connectors",
]
