"""TRACE Core API authentication and OPA authorization exports."""

from trace_api.auth.jwt import (
    JWKSCache,
    decode_oidc_token,
    get_current_user,
    get_jwks_cache,
    is_recent_auth,
    require_recent_auth,
)
from trace_api.auth.opa import OPAClient, get_opa_client, require_policy

__all__ = [
    "JWKSCache",
    "OPAClient",
    "decode_oidc_token",
    "get_current_user",
    "get_jwks_cache",
    "get_opa_client",
    "is_recent_auth",
    "require_policy",
    "require_recent_auth",
]
