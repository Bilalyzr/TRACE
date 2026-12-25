"""Inter-zone NATS JetStream contracts and trust-zone invariants (COL-12)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, field_validator

from trace_domain.enums import FailureCode


class CollectRequest(BaseModel):
    """Core -> Enclave collection job.

    COL-12 guardrail: accepts ONLY job_id, url, egress_profile, and nav_budget.
    Rejects any extra field (such as victim PII) via extra='forbid'.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: UUID = Field(default_factory=uuid4)
    url: AnyHttpUrl
    egress_profile: Literal["in-mobile", "desktop", "enclave-default"] = "in-mobile"

    @field_validator("url")
    @classmethod
    def reject_private_fields(cls, value: AnyHttpUrl) -> AnyHttpUrl:
        if value.username or value.password or value.fragment or value.query:
            raise ValueError("URL credentials, fragments and query data are forbidden")
        return value

    nav_budget: int = Field(strict=True, default=8, ge=1, le=8)


class CollectResult(BaseModel):
    """Enclave -> Core collection outcome summary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: UUID
    url: AnyHttpUrl
    success: bool
    http_status: int | None = None
    failure_code: FailureCode | None = None
    failure_detail: str | None = None
    final_url: str | None = None
    title: str | None = None
    redirect_chain: list[dict[str, Any]] = Field(default_factory=list)
    manifest_uri: str | None = Field(default=None, max_length=1024)
    manifest_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    artefacts: list[dict[str, Any]] = Field(default_factory=list)
    page_flags: dict[str, Any] = Field(default_factory=dict)
    guardrail_blocks: list[dict[str, Any]] = Field(default_factory=list)
    quarantine_findings: list[dict[str, Any]] = Field(default_factory=list)
    nav_steps: list[dict[str, Any]] = Field(default_factory=list)
    completed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class EnrichRequest(BaseModel):
    """Core -> Enclave enrichment job.

    COL-12 guardrail: accepts ONLY job_id, domain, egress_profile, and nav_budget.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: UUID = Field(default_factory=uuid4)
    domain: str = Field(min_length=1, max_length=253)
    egress_profile: Literal["in-mobile", "desktop", "enclave-default"] = "enclave-default"

    @field_validator("domain")
    @classmethod
    def domain_only(cls, value: str) -> str:
        labels = value.lower().split(".")
        if (
            len(labels) < 2
            or not labels[-1].isalpha()
            or not all(
                re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
            )
        ):
            raise ValueError("Expected a DNS hostname")
        return value.lower()

    nav_budget: int = Field(strict=True, default=1, ge=1, le=8)


class EnrichResult(BaseModel):
    """Enclave -> Core enrichment outcome summary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: UUID
    domain: str = Field(min_length=1, max_length=253)
    success: bool
    failure_code: FailureCode | None = None
    observations: list[dict[str, Any]] = Field(default_factory=list)
    completed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
