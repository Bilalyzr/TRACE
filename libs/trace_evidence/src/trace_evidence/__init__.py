"""TRACE evidence hashing, Ed25519 signing, and WORM storage."""

from trace_evidence.worm import StoredEvidence, WORMStore

__version__ = "0.1.0"

__all__ = ["StoredEvidence", "WORMStore", "__version__"]
