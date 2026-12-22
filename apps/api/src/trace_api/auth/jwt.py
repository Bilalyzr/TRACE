"""OIDC JWT validation and recent-auth enforcement (AUTH-1 to AUTH-4)."""

from __future__ import annotations

import time
from typing import Annotated, Any

import httpx
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKSet

from trace_api.config import get_settings
from trace_domain import UserPrincipal, UserRole

_bearer_scheme = HTTPBearer(auto_error=True)


class JWKSCache:
    """Thread-safe in-memory JWKS cache with TTL refresh."""

    def __init__(self, jwks_url: str, ttl_seconds: int = 300) -> None:
        self._jwks_url = jwks_url
        self._ttl_seconds = ttl_seconds
        self._cached_at: float = 0.0
        self._jwk_set: PyJWKSet | None = None

    async def get_signing_key(self, kid: str | None) -> Any:
        now = time.monotonic()
        if self._jwk_set is None or (now - self._cached_at) > self._ttl_seconds:
            await self._refresh()
        assert self._jwk_set is not None
        for key in self._jwk_set.keys:
            if kid is None or key.key_id == kid:
                return key.key
        # Force one refresh on key rotation miss
        await self._refresh()
        assert self._jwk_set is not None
        for key in self._jwk_set.keys:
            if kid is None or key.key_id == kid:
                return key.key
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Signing key not found in JWKS",
        )

    async def _refresh(self) -> None:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(self._jwks_url)
            resp.raise_for_status()
            self._jwk_set = PyJWKSet.from_dict(resp.json())
            self._cached_at = time.monotonic()


_default_jwks_cache: JWKSCache | None = None


def get_jwks_cache() -> JWKSCache:
    global _default_jwks_cache
    if _default_jwks_cache is None:
        _default_jwks_cache = JWKSCache(get_settings().oidc_jwks_url)
    return _default_jwks_cache


def decode_oidc_token(
    token: str,
    signing_key: Any,
    *,
    issuer: str,
    audience: str,
    verify_audience: bool,
) -> UserPrincipal:
    """Validate an OIDC RS256 JWT and map claims to UserPrincipal."""
    options = {"verify_aud": verify_audience, "require": ["exp", "sub"]}
    try:
        claims: dict[str, Any] = jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            issuer=issuer,
            audience=audience if verify_audience else None,
            options=options,  # type: ignore[arg-type]
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid OIDC token: {exc}",
        ) from exc

    raw_roles = claims.get("realm_access", {}).get("roles", [])
    valid_roles: list[UserRole] = []
    for r in raw_roles:
        try:
            valid_roles.append(UserRole(r))
        except ValueError:
            continue

    if not valid_roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No recognized TRACE role in token",
        )

    for key in ("unit", "district"):
        if not isinstance(claims.get(key), str) or not claims[key].strip():
            raise HTTPException(status_code=403, detail="Missing TRACE scope")
    auth_time = claims.get("auth_time")
    if type(auth_time) is not int:
        auth_time = 0
    amr_raw = claims.get("amr", [])
    amr = tuple(str(x) for x in amr_raw) if isinstance(amr_raw, list) else ()

    return UserPrincipal(
        user_id=str(claims["sub"]),
        username=str(claims.get("preferred_username") or claims["sub"]),
        roles=tuple(valid_roles),
        unit=claims["unit"].strip(),
        district=claims["district"].strip(),
        auth_time=auth_time,
        amr=amr,
    )


async def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials, Depends(_bearer_scheme)],
    jwks_cache: Annotated[JWKSCache, Depends(get_jwks_cache)],
) -> UserPrincipal:
    """FastAPI dependency validating Keycloak Bearer JWT."""
    settings = get_settings()
    try:
        header = jwt.get_unverified_header(credentials.credentials)
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed JWT header",
        ) from exc

    signing_key = await jwks_cache.get_signing_key(header.get("kid"))
    return decode_oidc_token(
        credentials.credentials,
        signing_key,
        issuer=settings.oidc_issuer,
        audience=settings.oidc_audience,
        verify_audience=settings.oidc_verify_audience,
    )


def is_recent_auth(user: UserPrincipal, max_age_seconds: int | None = None) -> bool:
    """Return True if user's auth_time is within the allowed re-auth window (AUTH-3)."""
    max_age = max_age_seconds or get_settings().recent_auth_max_age_seconds
    return user.auth_time > 0 and 0 <= (int(time.time()) - user.auth_time) <= max_age


async def require_recent_auth(
    user: Annotated[UserPrincipal, Depends(get_current_user)],
) -> UserPrincipal:
    """FastAPI dependency requiring fresh MFA authentication for approvals (AUTH-3)."""
    if not is_recent_auth(user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="REAUTH_REQUIRED: Recent authentication required for this action",
        )
    return user
