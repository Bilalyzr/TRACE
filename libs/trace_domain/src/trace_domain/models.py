"""Core Pydantic v2 domain models, auth context, and audit schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from trace_domain.enums import (
    AdmiraltyGrade,
    BlacklistStatus,
    FraudCategory,
    IndicatorType,
    MentionRole,
    RegistryStatus,
    UserRole,
    VerificationStatus,
)


class UserPrincipal(BaseModel):
    """Authenticated OIDC user extracted from Keycloak JWT."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: str = Field(min_length=1, max_length=128)
    username: str = Field(min_length=1, max_length=128)
    roles: tuple[UserRole, ...]
    unit: str = Field(default="hq", min_length=1, max_length=64)
    district: str = Field(default="statewide", min_length=1, max_length=64)
    auth_time: int = Field(ge=0)
    amr: tuple[str, ...] = ()


class IndicatorSummary(BaseModel):
    """Canonical representation of an extracted or tracked fraud indicator."""

    model_config = ConfigDict(extra="forbid")

    id: UUID = Field(default_factory=uuid4)
    indicator_type: IndicatorType
    canonical_value: str = Field(min_length=1, max_length=2048)
    registry_status: RegistryStatus = RegistryStatus.NEW
    blacklist_status: BlacklistStatus = BlacklistStatus.UNKNOWN
    admiralty_grade: AdmiraltyGrade = AdmiraltyGrade.F6
    unit: str = Field(default="hq", max_length=64)
    district: str = Field(default="statewide", max_length=64)


class MentionRecord(BaseModel):
    """Indicator attribution within a complaint (enforcing victim PII isolation)."""

    model_config = ConfigDict(extra="forbid")

    id: UUID = Field(default_factory=uuid4)
    complaint_id: UUID
    indicator_id: UUID | None = None
    role: MentionRole = MentionRole.UNKNOWN
    is_victim_pii: bool = False


class AssessmentSummary(BaseModel):
    """AI/rule risk assessment awaiting or holding human verification."""

    model_config = ConfigDict(extra="forbid")

    id: UUID = Field(default_factory=uuid4)
    indicator_id: UUID
    fraud_category: FraudCategory
    risk_score: float = Field(ge=0.0, le=100.0)
    verification_status: VerificationStatus = VerificationStatus.PENDING
    verified_by: str | None = None
    whitelisted_conflict: bool = False
    model_version: str | None = None
    prompt_template_hash: str | None = None
    ruleset_version: str | None = None


class AuditEventRecord(BaseModel):
    """Append-only tamper-evident audit log entry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    seq_no: int = Field(ge=1)
    ts: datetime
    actor: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    object_ref: str = Field(min_length=1, max_length=256)
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    hash: str = Field(pattern=r"^[a-f0-9]{64}$")


class AuditChainVerifyResult(BaseModel):
    """Outcome of cryptographic audit chain verification."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    checked_count: int = Field(ge=0)
    first_broken_seq: int | None = None
    first_broken_id: UUID | None = None
    reason: str | None = None
    latest_hash: str | None = None


class DailyAnchorReport(BaseModel):
    """Ed25519-signed daily root-hash anchor of the audit chain."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    anchor_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    event_count: int = Field(ge=0)
    root_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    signature_hex: str = Field(min_length=128, max_length=128)
    public_key_hex: str = Field(min_length=64, max_length=64)
    anchored_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
