"""Runtime configuration for TRACE Core API (loaded from environment / OpenBao)."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Core API settings with zero hardcoded production secrets."""

    model_config = SettingsConfigDict(
        env_prefix="TRACE_",
        env_file=".env",
        extra="ignore",
    )

    environment: str = "dev"
    database_url: str = Field(
        default="postgresql+asyncpg://trace_app:CHANGE_ME_POSTGRES_PASSWORD@127.0.0.1:5432/trace"
    )
    audit_database_url: str = Field(
        default=(
            "postgresql+asyncpg://trace_audit_writer:CHANGE_ME_AUDIT_WRITER_PASSWORD"
            "@127.0.0.1:5432/trace"
        )
    )
    audit_writer_password: str = Field(default="CHANGE_ME_AUDIT_WRITER_PASSWORD")
    pii_encryption_key: str = Field(default="CHANGE_ME_PII_ENCRYPTION_KEY")
    openbao_addr: str = Field(default="http://openbao:8200")
    openbao_token: str = Field(default="")

    oidc_issuer: str = Field(default="http://keycloak:8080/realms/trace")
    oidc_jwks_url: str = Field(
        default="http://keycloak:8080/realms/trace/protocol/openid-connect/certs"
    )
    oidc_audience: str = Field(default="trace-api")
    oidc_verify_audience: bool = Field(default=False)
    recent_auth_max_age_seconds: int = Field(default=900)

    opa_url: str = Field(default="http://opa:8181/v1/data/trace/authz")
    opa_agent_tools_url: str = Field(default="http://opa:8181/v1/data/trace/agents/allow_tool")
    valkey_url: str = Field(default="redis://valkey:6379/0")
    llm_base_url: str = Field(default="http://llama-server-mock:8081")
    llm_backend: str = Field(default="llamacpp")
    langfuse_url: str = Field(default="http://langfuse:3000")
    langfuse_public_key: str = Field(default="")
    langfuse_secret_key: str = Field(default="")
    audit_anchor_ed25519_seed_hex: str = Field(default="")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
