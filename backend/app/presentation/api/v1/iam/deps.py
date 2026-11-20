"""FastAPI dependencies for the IAM routers."""
from __future__ import annotations

import hmac
from typing import Callable

from fastapi import Depends, Header, HTTPException, Request

from backend.app.application.iam.iam_auth import Unauthorized
from backend.app.domain.iam.entities import IamError, Operator
from backend.app.domain.iam.enums import SocRole
from backend.app.infrastructure.iam.runtime import IamRuntime


def get_runtime(request: Request) -> IamRuntime:
    rt = getattr(request.app.state, "iam", None)
    if rt is None:
        raise HTTPException(503, "IAM service is not initialised (Redis/DB unavailable)")
    return rt


def _bearer(authorization: str | None) -> str | None:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def service_key_ok(rt: IamRuntime, key: str | None) -> bool:
    return bool(key) and hmac.compare_digest(key, rt.container.settings.SERVICE_API_KEY)


async def require_service(
    rt: IamRuntime = Depends(get_runtime), x_service_key: str | None = Header(None),
) -> IamRuntime:
    """Model pipeline / simulated apps authenticate with a shared service key."""
    if not service_key_ok(rt, x_service_key):
        raise HTTPException(401, "Missing or invalid X-Service-Key")
    return rt


def operator_with(min_role: SocRole) -> Callable:
    async def dep(rt: IamRuntime = Depends(get_runtime), authorization: str | None = Header(None)) -> Operator:
        token = _bearer(authorization)
        if not token:
            raise HTTPException(401, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})
        try:
            async with rt.container.read() as s:            # D3.1: session + current operator record
                op = await rt.soc_auth.authenticate(s, token)
        except Unauthorized as exc:
            raise HTTPException(401, exc.message, headers={"WWW-Authenticate": "Bearer"}) from exc
        if op.rank < min_role.rank:
            raise HTTPException(403, f"Requires role {min_role.value}")
        return op
    return dep


analyst = operator_with(SocRole.ANALYST)
lead = operator_with(SocRole.LEAD)
admin = operator_with(SocRole.ADMIN)


async def service_or_operator(
    rt: IamRuntime = Depends(get_runtime), authorization: str | None = Header(None),
    x_service_key: str | None = Header(None),
) -> str:
    """Either the service key or a SOC admin/lead token. Returns the caller label."""
    if service_key_ok(rt, x_service_key):
        return "service"
    token = _bearer(authorization)
    if token:
        try:
            async with rt.container.read() as s:            # D3.1: session + current operator record
                op = await rt.soc_auth.authenticate(s, token)
        except Unauthorized as exc:
            raise HTTPException(401, exc.message) from exc
        if op.rank >= SocRole.LEAD.rank:
            return op.username
        raise HTTPException(403, "Requires soc_lead")
    raise HTTPException(401, "Provide X-Service-Key or a SOC bearer token")


def install_error_handlers(app) -> None:
    from fastapi.responses import JSONResponse

    @app.exception_handler(IamError)
    async def _iam_error(_: Request, exc: IamError):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})
