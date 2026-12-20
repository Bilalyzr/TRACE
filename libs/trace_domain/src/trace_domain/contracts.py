"""Inter-zone NATS JetStream contracts and trust-zone invariants."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field

from trace_domain.enums import FailureCode


class CollectRequest(BaseModel):
    """Core -> Enclave collection job.

    Guardrail: carries ONLY target URL/domain metadata; NEVER victim PII.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: UUID = Field(default_factory=uuid4)
    target_url: AnyHttpUrl
    locale: str = Field(default="en-IN", max_length=16)
    device_profile: str = Field(default="mobile-android", max_length=32)
    requested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class CollectResult(BaseModel):
    """Enclave -> Core collection outcome summary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: UUID
    target_url: AnyHttpUrl
    success: bool
    http_status: int | None = None
    failure_code: FailureCode | None = None
    evidence_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    completed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class EnrichRequest(BaseModel):
    """Core -> Enclave enrichment job.

    Guardrail: carries ONLY domain/hostname/IP observable; NEVER victim PII.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: UUID = Field(default_factory=uuid4)
    domain: str = Field(min_length=1, max_length=253)
    requested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class EnrichResult(BaseModel):
    """Enclave -> Core enrichment outcome summary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: UUID
    domain: str = Field(min_length=1, max_length=253)
    success: bool
    failure_code: FailureCode | None = None
    completed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
