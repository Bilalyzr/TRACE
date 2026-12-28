"""OPA policy enforcement client and FastAPI route dependencies (REQ-RBAC-1..3)."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Annotated, Any

import httpx
from fastapi import Depends, HTTPException, status

from trace_api.auth.jwt import get_current_user, is_recent_auth
from trace_api.config import get_settings
from trace_domain import UserPrincipal

log = logging.getLogger(__name__)


class OPAClient:
    """Fail-closed OPA evaluation client."""

    def __init__(self, opa_base_url: str | None = None) -> None:
        self._opa_base_url = (opa_base_url or get_settings().opa_url).rstrip("/")

    async def check_allow(
        self,
        *,
        action: str,
        user: UserPrincipal,
        resource: dict[str, Any] | None = None,
    ) -> bool:
        payload = {
            "input": {
                "action": action,
                "user": {
                    "id": user.user_id,
                    "username": user.username,
                    "roles": [r.value for r in user.roles],
                    "unit": user.unit,
                    "district": user.district,
                    "recent_auth": is_recent_auth(user),
                },
                "resource": resource or {},
            }
        }
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(f"{self._opa_base_url}/allow", json=payload)
                resp.raise_for_status()
                return bool(resp.json().get("result") is True)
        except httpx.HTTPError as exc:
            log.warning(
                "OPA fail-closed denial action=%s user=%s err=%s",
                action,
                user.user_id,
                type(exc).__name__,
            )
            return False


def get_opa_client() -> OPAClient:
    return OPAClient()


def require_policy(
    action: str,
    resource_fn: Callable[..., dict[str, Any] | Awaitable[dict[str, Any]]] | None = None,
) -> Callable[..., Awaitable[UserPrincipal]]:
    """FastAPI dependency enforcing OPA policy evaluation on a route."""

    async def _dependency(
        user: Annotated[UserPrincipal, Depends(get_current_user)],
        opa: Annotated[OPAClient, Depends(get_opa_client)],
    ) -> UserPrincipal:
        resource: dict[str, Any] = {}
        if resource_fn is not None:
            res = resource_fn()
            if isinstance(res, dict):
                resource = res
            else:
                resource = await res
        allowed = await opa.check_allow(action=action, user=user, resource=resource)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"OPA policy denied action '{action}'",
            )
        return user

    return _dependency
