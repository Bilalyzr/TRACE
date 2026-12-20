"""TRACE evidence hashing, Ed25519 signing, manifests, and WORM storage."""

from trace_evidence.manifest import (
    CaptureManifest,
    EvidenceArtifactEntry,
    ManifestVerificationResult,
    build_and_sign_manifest,
    request_rfc3161_timestamp,
    verify_manifest_and_artefacts,
)
from trace_evidence.signing import (
    EnvelopeSignatureError,
    SignedNatsEnvelope,
    sign_nats_envelope,
    verify_nats_envelope,
)
from trace_evidence.worm import EvidenceStorageBackend, StoredEvidence, WORMStore

__version__ = "0.1.0"

__all__ = [
    "CaptureManifest",
    "EnvelopeSignatureError",
    "EvidenceArtifactEntry",
    "EvidenceStorageBackend",
    "ManifestVerificationResult",
    "SignedNatsEnvelope",
    "StoredEvidence",
    "WORMStore",
    "__version__",
    "build_and_sign_manifest",
    "request_rfc3161_timestamp",
    "sign_nats_envelope",
    "verify_manifest_and_artefacts",
    "verify_nats_envelope",
]
