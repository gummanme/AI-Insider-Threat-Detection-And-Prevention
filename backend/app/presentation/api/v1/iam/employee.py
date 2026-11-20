"""Employee-facing IAM API: login, MFA, sessions, authorisation checks. Mounted at /api/v1/iam."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select

from backend.app.application.iam.iam_auth import LoginRequest, derive_totp_secret
from backend.app.application.iam.serializers import event_dict
from backend.app.domain.iam.clock import iso, utcnow
from backend.app.domain.iam.entities import NotFound, Operator
from backend.app.infrastructure.iam.db_models import AccessEvent, OrgUser, UserBaseline, UserRestriction
from backend.app.infrastructure.iam.runtime import IamRuntime
from backend.app.presentation.api.v1.iam.deps import (
    analyst, get_runtime, lead, require_service, service_key_ok, service_or_operator,
)

router = APIRouter(prefix="/iam", tags=["IAM"])


class LoginBody(BaseModel):
    user_id: str
    password: str | None = None
    device_id: str = ""
    ip: str = ""
    lat: float | None = None
    lon: float | None = None
    country: str = ""
    city: str = ""
    timestamp: datetime | None = Field(None, description="Event time (replay/simulation only)")
    totp_code: str | None = None


class MfaBody(BaseModel):
    login_id: int
    code: str


class StepUpBody(BaseModel):
    access_token: str
    code: str


class ClaimBody(BaseModel):
    login_id: int
    claim_token: str


class RefreshBody(BaseModel):
    refresh_token: str


class AuthzBody(BaseModel):
    user: str
    action: str
    resource: str
    context: dict[str, Any] = Field(default_factory=dict)


class ElevateBody(BaseModel):
    user: str
    role: str
    minutes: int = 60
    reason: str = ""


def _outcome_json(o) -> dict[str, Any]:
    body: dict[str, Any] = {"status": o.status, "decision": o.decision.value, "login_id": o.event_id,
                            "reasons": o.reasons, "message": o.message}
    if o.tokens:
        body.update(o.tokens)
    if o.claim_token:
        body["claim_token"] = o.claim_token
    return body


@router.post("/auth/login")
async def login(body: LoginBody, rt: IamRuntime = Depends(get_runtime), x_service_key: str | None = Header(None)):
    """Risk-adaptive login. Outcomes: authenticated | mfa_required | pending_approval | denied (403).

    `password` may be omitted only by trusted callers presenting X-Service-Key (the replay/IdP).
    """
    trusted = service_key_ok(rt, x_service_key)
    if body.timestamp is not None and not trusted:
        raise HTTPException(403, "timestamp override requires X-Service-Key")
    async with rt.container.write() as s:
        out = await rt.auth.login(s, LoginRequest(
            user_id=body.user_id, password=body.password, device_id=body.device_id, ip=body.ip, lat=body.lat,
            lon=body.lon, country=body.country, city=body.city, timestamp=body.timestamp,
            totp_code=body.totp_code, trusted_caller=trusted and body.password is None))
    payload = _outcome_json(out)
    if out.status == "denied":
        raise HTTPException(403, detail=payload)
    return payload


@router.post("/auth/mfa/verify")
async def mfa_verify(body: MfaBody, rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.write() as s:
        out = await rt.auth.verify_mfa(s, body.login_id, body.code)
    return _outcome_json(out)


@router.post("/auth/mfa/step-up")
async def mfa_step_up(body: StepUpBody, rt: IamRuntime = Depends(get_runtime)):
    """Re-verify MFA on an existing session (after 'Force MFA re-verify' or a step_up decision)."""
    async with rt.container.write() as s:
        return await rt.auth.step_up_session(s, body.access_token, body.code)


@router.post("/auth/login/claim")
async def claim_login(body: ClaimBody, rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.write() as s:
        out = await rt.auth.claim(s, body.login_id, body.claim_token)
    return _outcome_json(out)


@router.post("/auth/refresh")
async def refresh(body: RefreshBody, rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.write() as s:
        return await rt.auth.refresh(s, body.refresh_token)


@router.post("/auth/logout")
async def logout(authorization: str | None = Header(None), rt: IamRuntime = Depends(get_runtime)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Not authenticated")
    async with rt.container.write() as s:
        await rt.auth.logout(s, authorization[7:].strip())
    return {"ok": True}


@router.get("/auth/me")
async def me(authorization: str | None = Header(None), rt: IamRuntime = Depends(get_runtime)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Not authenticated")
    async with rt.container.read() as s:
        user, sess = await rt.auth.validate_access(s, authorization[7:].strip())
        return {"user_id": user.user_id, "name": user.name, "account_state": user.account_state,
                "mfa_verified": sess.get("mfa") == "1", "risk": await rt.container.risk.current(user.user_id)}


@router.post("/authz/check")
async def authz_check(body: AuthzBody, rt: IamRuntime = Depends(require_service)):
    """Called by the simulated applications. Every decision is stored and audited."""
    async with rt.container.write() as s:
        return await rt.authz.check(s, body.user, body.action, body.resource, body.context)


@router.post("/authz/elevate")
async def authz_elevate(body: ElevateBody, op: Operator = Depends(lead), rt: IamRuntime = Depends(get_runtime)):
    """Just-in-time elevation of a privileged role, with an expiry."""
    async with rt.container.write() as s:
        row = await rt.authz.elevate(s, op, body.user, body.role, body.minutes, body.reason)
        return {"user": row.user_id, "role": row.role, "expires_at": iso(row.expires_at), "granted_by": row.granted_by}


@router.get("/users")
async def list_users(q: str = "", limit: int = 50, state: str = "", op: Operator = Depends(analyst),
                     rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        stmt = select(OrgUser).order_by(OrgUser.risk_score.desc(), OrgUser.user_id).limit(min(limit, 200))
        if q:
            like = f"%{q}%"
            stmt = stmt.where(OrgUser.user_id.ilike(like) | OrgUser.name.ilike(like))
        if state:
            stmt = stmt.where(OrgUser.account_state == state)
        rows = (await s.execute(stmt)).scalars().all()
        out = []
        for u in rows:
            out.append({"user_id": u.user_id, "name": u.name, "job_role": u.job_role, "department": u.department,
                        "functional_unit": u.functional_unit, "account_state": u.account_state,
                        "employment_status": u.employment_status, "risk": await rt.container.risk.current(u.user_id)})
        return out


@router.get("/users/{user_id}")
async def get_user(user_id: str, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        u = await s.get(OrgUser, user_id)
        if u is None:
            raise NotFound(f"Unknown user {user_id}")
        base = await s.get(UserBaseline, user_id)
        restr = (await s.execute(select(UserRestriction).where(
            UserRestriction.user_id == user_id, UserRestriction.active.is_(True)))).scalars().all()
        roles = await rt.authz.active_roles(s, u, utcnow())
        return {
            "user_id": u.user_id, "name": u.name, "email": u.email, "job_role": u.job_role,
            "department": u.department, "functional_unit": u.functional_unit, "team": u.team,
            "supervisor": u.supervisor, "employment_status": u.employment_status,
            "termination_date": iso(u.termination_date), "account_state": u.account_state,
            "is_privileged": u.is_privileged, "roles": sorted(roles),
            "risk": await rt.container.risk.current(user_id),
            "sessions": len(await rt.container.sessions.list_for_user(user_id)),
            "baseline": None if base is None else {
                "work_hours": [base.work_start_hour, base.work_end_hour], "workdays": base.workdays,
                "known_devices": base.known_devices, "home": {"city": base.home_city, "country": base.home_country},
                "known_countries": base.known_countries},
            "restrictions": [{"id": r.id, "kind": r.kind, "value": r.value, "action_id": r.action_id,
                              "expires_at": iso(r.expires_at)} for r in restr],
        }


@router.get("/auth/login/{login_id}/status")
async def login_status(login_id: int, rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        ev = await s.get(AccessEvent, login_id)
        if ev is None or ev.kind != "login":
            raise NotFound("Unknown login")
        return {"login_id": ev.id, "status": ev.status, "expires_at": iso(ev.expires_at)}


@router.get("/dev/totp/{user_id}", include_in_schema=False)
async def dev_totp(user_id: str, rt: IamRuntime = Depends(require_service)):
    """Development helper: the current TOTP code, so demos/replay can answer MFA challenges."""
    if not rt.container.settings.IAM_DEMO_ENDPOINTS:
        raise HTTPException(404)
    import pyotp
    secret = derive_totp_secret(rt.container.settings.SECRET_KEY, user_id)
    return {"user_id": user_id, "code": pyotp.TOTP(secret).now()}
