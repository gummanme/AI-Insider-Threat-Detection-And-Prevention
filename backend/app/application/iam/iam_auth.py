"""Employee authentication: password + TOTP, risk-adaptive login, Redis-backed sessions."""
from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
import jwt
import pyotp
import structlog
from sqlalchemy import select

from backend.app.application.iam.identity import record_login
from backend.app.application.iam.login_risk import LoginContext, LoginSubject, assess_login
from backend.app.application.iam.serializers import event_dict
from backend.app.domain.iam.clock import to_naive_utc, utcnow
from backend.app.domain.iam.entities import Conflict, Forbidden, IamError, NotFound
from backend.app.domain.iam.enums import AccountState, ApprovalStatus, LoginDecision
from backend.app.infrastructure.iam import geo
from backend.app.infrastructure.iam.container import IamContainer
from backend.app.infrastructure.iam.db_models import (
    AccessEvent, Device, OrgUser, UserBaseline, UserRestriction,
)

logger = structlog.get_logger("app.iam.auth")

ACCESS_TYP = "iam_access"
REFRESH_TYP = "iam_refresh"
_ALGO = "HS256"


class Unauthorized(IamError):
    status_code = 401
    commit_on_error = True      # failed-auth audit entries must be persisted


class TooManyAttempts(IamError):
    status_code = 429
    commit_on_error = True      # the audit entry of the refused attempt must be persisted


async def guard_attempts(container, session, key: str, *, actor: str, actor_type: str) -> None:
    """Refuse an authentication attempt while `key` is over the failure limit (429)."""
    wait = await container.auth_throttle.blocked(key)
    if wait:
        await container.audit.append(session, event_type="auth.throttled", actor=actor, actor_type=actor_type,
                                     subject=actor, detail={"key": key.split(":", 1)[0], "retry_after_seconds": wait},
                                     automatic=False)
        raise TooManyAttempts(f"Too many failed attempts. Try again in {wait} seconds.")


def derive_totp_secret(secret_key: str, user_id: str) -> str:
    """Deterministic demo TOTP secret so the replay script can answer MFA challenges."""
    import base64
    raw = hashlib.sha256(f"{secret_key}:totp:{user_id}".encode()).digest()[:20]
    return base64.b32encode(raw).decode()


def hash_password(password: str, rounds: int = 8) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=rounds)).decode()


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except ValueError:
        return False


def verify_totp(secret: str, code: str) -> bool:
    return bool(secret) and pyotp.TOTP(secret).verify(code.strip(), valid_window=1)


@dataclass
class LoginRequest:
    user_id: str
    password: str | None = None            # None is only allowed for trusted callers (replay/IdP)
    device_id: str = ""
    ip: str = ""
    lat: float | None = None
    lon: float | None = None
    country: str = ""
    city: str = ""
    timestamp: datetime | None = None
    totp_code: str | None = None
    trusted_caller: bool = False


@dataclass
class LoginOutcome:
    status: str                         # authenticated | mfa_required | pending_approval | denied
    decision: LoginDecision
    event_id: int | None = None
    tokens: dict[str, Any] | None = None
    claim_token: str | None = None
    reasons: list[dict] = field(default_factory=list)
    message: str = ""


class IamAuthService:
    def __init__(self, container: IamContainer) -> None:
        self.c = container

    # ------------------------------------------------------------------- tokens
    def _encode(self, claims: dict[str, Any], ttl: timedelta) -> str:
        now = datetime.now(timezone.utc)
        payload = {**claims, "iat": int(now.timestamp()), "exp": int((now + ttl).timestamp()), "jti": uuid.uuid4().hex}
        return jwt.encode(payload, self.c.settings.SECRET_KEY, algorithm=_ALGO)

    def _decode(self, token: str, typ: str) -> dict[str, Any]:
        try:
            claims = jwt.decode(token, self.c.settings.SECRET_KEY, algorithms=[_ALGO])
        except jwt.ExpiredSignatureError as exc:
            raise Unauthorized("Token expired") from exc
        except jwt.InvalidTokenError as exc:
            raise Unauthorized("Invalid token") from exc
        if claims.get("typ") != typ:
            raise Unauthorized("Wrong token type")
        return claims

    async def _open_session(self, user: OrgUser, *, mfa: bool, device: str, ip: str) -> dict[str, Any]:
        s = self.c.settings
        sid = uuid.uuid4().hex
        refresh_ttl = timedelta(hours=s.IAM_REFRESH_TOKEN_HOURS)
        refresh = self._encode({"sub": user.user_id, "sid": sid, "typ": REFRESH_TYP}, refresh_ttl)
        refresh_jti = jwt.decode(refresh, options={"verify_signature": False})["jti"]
        await self.c.sessions.create(sid, user.user_id, mfa=mfa, device=device, ip=ip,
                                     ttl_seconds=int(refresh_ttl.total_seconds()), refresh_jti=refresh_jti)
        access = self._encode({"sub": user.user_id, "sid": sid, "typ": ACCESS_TYP, "mfa": mfa},
                              timedelta(minutes=s.IAM_ACCESS_TOKEN_MINUTES))
        return {"access_token": access, "refresh_token": refresh, "token_type": "bearer",
                "expires_in": s.IAM_ACCESS_TOKEN_MINUTES * 60, "session_id": sid, "mfa_verified": mfa}

    async def validate_access(self, session, token: str) -> tuple[OrgUser, dict[str, str]]:
        """Decode the JWT AND check the Redis session, so revocation is instant."""
        claims = self._decode(token, ACCESS_TYP)
        data = await self.c.sessions.get(claims["sid"])
        if data is None:
            raise Unauthorized("Session has been revoked or expired")
        user = await session.get(OrgUser, claims["sub"])
        if user is None or user.account_state in (AccountState.SUSPENDED.value, AccountState.TERMINATED.value):
            raise Unauthorized("Account is not active")
        return user, data

    async def refresh(self, session, refresh_token: str) -> dict[str, Any]:
        claims = self._decode(refresh_token, REFRESH_TYP)
        data = await self.c.sessions.get(claims["sid"])
        if data is None or data.get("refresh_jti") != claims["jti"]:
            raise Unauthorized("Refresh token is no longer valid")
        user = await session.get(OrgUser, claims["sub"])
        if user is None or user.account_state in (AccountState.SUSPENDED.value, AccountState.TERMINATED.value):
            await self.c.sessions.revoke(claims["sid"])
            raise Unauthorized("Account is not active")
        s = self.c.settings
        new_refresh = self._encode({"sub": user.user_id, "sid": claims["sid"], "typ": REFRESH_TYP},
                                   timedelta(hours=s.IAM_REFRESH_TOKEN_HOURS))
        await self.c.sessions.set_field(claims["sid"], "refresh_jti", jwt.decode(new_refresh, options={"verify_signature": False})["jti"])
        mfa = data.get("mfa") == "1"
        access = self._encode({"sub": user.user_id, "sid": claims["sid"], "typ": ACCESS_TYP, "mfa": mfa},
                              timedelta(minutes=s.IAM_ACCESS_TOKEN_MINUTES))
        return {"access_token": access, "refresh_token": new_refresh, "token_type": "bearer",
                "expires_in": s.IAM_ACCESS_TOKEN_MINUTES * 60, "session_id": claims["sid"], "mfa_verified": mfa}

    async def logout(self, session, token: str) -> None:
        claims = self._decode(token, ACCESS_TYP)
        data = await self.c.sessions.get(claims["sid"])
        await self.c.sessions.revoke(claims["sid"])
        user = await session.get(OrgUser, claims["sub"])
        if data is not None and user is not None:
            await record_login(session, user, utcnow(), data.get("device", ""), data.get("ip", ""), activity="Logoff")

    # --------------------------------------------------------------------- login
    async def _subject(self, session, user: OrgUser, ctx: LoginContext, now: datetime) -> tuple[LoginSubject, bool]:
        base = await session.get(UserBaseline, user.user_id)
        last = await self.c.last_login.get(user.user_id)
        device = await session.get(Device, ctx.device_id) if ctx.device_id else None
        restrictions = (await session.execute(select(UserRestriction).where(
            UserRestriction.user_id == user.user_id, UserRestriction.active.is_(True)))).scalars().all()
        live = [r for r in restrictions if r.expires_at is None or r.expires_at > now]
        locked = any(r.kind == "login_lock" for r in live)
        subject = LoginSubject(
            account_state=user.account_state,
            risk=await self.c.risk.current(user.user_id, now),
            known_devices=list(base.known_devices) if base else [],
            known_countries=list(base.known_countries) if base else ["US"],
            work_start_hour=base.work_start_hour if base else 7,
            work_end_hour=base.work_end_hour if base else 19,
            workdays=list(base.workdays) if base else [0, 1, 2, 3, 4],
            last_login_ts=datetime.fromtimestamp(last["ts"], timezone.utc).replace(tzinfo=None) if last else None,
            last_login_lat=last["lat"] if last else (base.home_lat if base else None),
            last_login_lon=last["lon"] if last else (base.home_lon if base else None),
            device_blocked=bool(device and device.blocked),
            device_hold=bool(device and device.login_hold),
            step_up_flagged=user.account_state == AccountState.STEP_UP_REQUIRED.value or any(r.kind == "step_up" for r in live),
        )
        if subject.last_login_ts is None:
            subject.last_login_lat = subject.last_login_lon = None   # no timestamp -> cannot compute speed
        return subject, locked

    async def login(self, session, req: LoginRequest) -> LoginOutcome:
        throttle_key = f"login:{req.user_id}"
        if not req.trusted_caller:
            await guard_attempts(self.c, session, throttle_key, actor=req.user_id, actor_type="user")
        user = await session.get(OrgUser, req.user_id)
        ok = user is not None
        if ok and not req.trusted_caller:
            ok = req.password is not None and verify_password(req.password, user.password_hash)
        if not ok:
            failures = 0 if req.trusted_caller else await self.c.auth_throttle.fail(throttle_key)
            await self.c.audit.append(session, event_type="auth.login_failed", actor=req.user_id, actor_type="user",
                                      subject=req.user_id, detail={"ip": req.ip, "device": req.device_id,
                                                                   "failed_attempts": failures})
            raise Unauthorized("Invalid credentials")
        assert user is not None
        if not req.trusted_caller:
            await self.c.auth_throttle.clear(throttle_key)

        now = to_naive_utc(req.timestamp) or utcnow()
        point = geo.locate(req.ip)
        lat = req.lat if req.lat is not None else (point.lat if point else None)
        lon = req.lon if req.lon is not None else (point.lon if point else None)
        country = req.country or (point.country if point else "")
        city = req.city or (point.city if point else "")
        ctx = LoginContext(user.user_id, now, req.ip, country, city, lat, lon, req.device_id)

        subject, locked = await self._subject(session, user, ctx, now)
        assessment = assess_login(ctx, subject, self.c.policies.authz.login)
        decision, reasons = assessment.decision, [r.as_dict() for r in assessment.reasons]
        if locked and decision != LoginDecision.DENY:
            decision = LoginDecision.DENY
            reasons.insert(0, {"code": "account_locked", "text": "Account temporarily locked by security policy", "weight": 100})

        event = AccessEvent(
            kind="login", user_id=user.user_id, ts=now, activity="Login", ip=req.ip, city=city, country=country,
            lat=lat, lon=lon, device_id=req.device_id, decision=decision.value, reasons=reasons,
            flagged=assessment.flagged or decision != LoginDecision.ALLOW, risk_at_decision=subject.risk,
            status=ApprovalStatus.AUTO.value)
        outcome = LoginOutcome(status="denied", decision=decision, reasons=reasons)

        if decision == LoginDecision.DENY:
            event.status = ApprovalStatus.DENIED.value
            event.resolved_by = "system"
            event.resolved_at = utcnow()
            outcome.message = reasons[0]["text"] if reasons else "Login denied"
        elif decision == LoginDecision.HOLD:
            ttl = self.c.settings.LOGIN_APPROVAL_TTL_SECONDS
            event.status = ApprovalStatus.PENDING.value
            event.expires_at = utcnow() + timedelta(seconds=ttl)
            outcome.claim_token = secrets.token_urlsafe(24)
            event.claim_hash = hashlib.sha256(outcome.claim_token.encode()).hexdigest()
            outcome.status = "pending_approval"
            outcome.message = f"Login held for analyst approval ({ttl // 60} min)"
        elif decision == LoginDecision.STEP_UP:
            outcome.status = "mfa_required"
            outcome.message = "MFA required"
            if req.totp_code:
                mfa_key = f"mfa:{user.user_id}"
                await guard_attempts(self.c, session, mfa_key, actor=user.user_id, actor_type="user")
                if verify_totp(user.totp_secret, req.totp_code):
                    await self.c.auth_throttle.clear(mfa_key)
                    outcome.status = "authenticated"
                else:
                    await self.c.auth_throttle.fail(mfa_key)
                    outcome.status, outcome.message = "denied", "Invalid MFA code"
        else:
            outcome.status = "authenticated"

        session.add(event)
        await session.flush()
        outcome.event_id = event.id

        if outcome.status == "authenticated":
            mfa = decision == LoginDecision.STEP_UP
            outcome.tokens = await self._open_session(user, mfa=mfa, device=req.device_id, ip=req.ip)
            event.session_id = outcome.tokens["session_id"]
            event.claimed = True
            await record_login(session, user, now, req.device_id, req.ip)
            if mfa and user.account_state == AccountState.STEP_UP_REQUIRED.value:
                user.account_state = AccountState.ACTIVE.value
            if lat is not None and lon is not None:
                await self.c.last_login.set(user.user_id, now.replace(tzinfo=timezone.utc).timestamp(), lat, lon)
        elif outcome.status == "mfa_required":
            await self.c.pending.r.set(f"mfa_challenge:{event.id}", user.user_id, ex=300)

        if decision == LoginDecision.HOLD:
            await self.c.pending.add(event.id, event.expires_at.replace(tzinfo=timezone.utc).timestamp(),
                                     self.c.settings.LOGIN_APPROVAL_TTL_SECONDS)
            await self.c.emit("login.pending", event_dict(event))
        elif event.flagged:
            await self.c.emit("login.flagged", event_dict(event))
        else:
            await self.c.emit("login.new", event_dict(event))

        await self.c.audit.append(
            session, event_type="auth.login", actor=user.user_id, actor_type="user", subject=user.user_id,
            detail={"decision": decision.value, "status": outcome.status, "reasons": reasons, "ip": req.ip,
                    "device": req.device_id, "event_id": event.id, "risk": subject.risk, "event_time": now},
            rule="login_risk")
        return outcome

    # ------------------------------------------------------------ MFA & held-login claim
    async def verify_mfa(self, session, event_id: int, code: str) -> LoginOutcome:
        event = await session.get(AccessEvent, event_id)
        if event is None or event.kind != "login" or event.decision != LoginDecision.STEP_UP.value or event.claimed:
            raise NotFound("No pending MFA challenge")
        if not await self.c.pending.r.exists(f"mfa_challenge:{event.id}"):
            raise Unauthorized("MFA challenge expired; log in again")
        user = await session.get(OrgUser, event.user_id)
        assert user is not None
        mfa_key = f"mfa:{user.user_id}"
        await guard_attempts(self.c, session, mfa_key, actor=user.user_id, actor_type="user")
        if not verify_totp(user.totp_secret, code):
            await self.c.auth_throttle.fail(mfa_key)
            await self.c.audit.append(session, event_type="auth.mfa_failed", actor=user.user_id, actor_type="user",
                                      subject=user.user_id, detail={"event_id": event.id})
            raise Unauthorized("Invalid MFA code")
        await self.c.auth_throttle.clear(mfa_key)
        await self.c.pending.r.delete(f"mfa_challenge:{event.id}")
        tokens = await self._open_session(user, mfa=True, device=event.device_id, ip=event.ip)
        event.claimed, event.session_id = True, tokens["session_id"]
        await record_login(session, user, event.ts, event.device_id, event.ip)
        if user.account_state == AccountState.STEP_UP_REQUIRED.value:
            user.account_state = AccountState.ACTIVE.value
        if event.lat is not None and event.lon is not None:
            await self.c.last_login.set(user.user_id, event.ts.replace(tzinfo=timezone.utc).timestamp(), event.lat, event.lon)
        await self.c.audit.append(session, event_type="auth.mfa_verified", actor=user.user_id, actor_type="user",
                                  subject=user.user_id, detail={"event_id": event.id})
        return LoginOutcome("authenticated", LoginDecision.STEP_UP, event.id, tokens)

    async def step_up_session(self, session, access_token: str, code: str) -> dict[str, Any]:
        """Re-verify MFA on an existing session (after 'Force MFA re-verify')."""
        user, data = await self.validate_access(session, access_token)
        claims = self._decode(access_token, ACCESS_TYP)
        mfa_key = f"mfa:{user.user_id}"
        await guard_attempts(self.c, session, mfa_key, actor=user.user_id, actor_type="user")
        if not verify_totp(user.totp_secret, code):
            await self.c.auth_throttle.fail(mfa_key)
            await self.c.audit.append(session, event_type="auth.mfa_failed", actor=user.user_id, actor_type="user",
                                      subject=user.user_id, detail={"sid": claims["sid"]})
            raise Unauthorized("Invalid MFA code")
        await self.c.auth_throttle.clear(mfa_key)
        await self.c.sessions.set_field(claims["sid"], "mfa", "1")
        if user.account_state == AccountState.STEP_UP_REQUIRED.value:
            user.account_state = AccountState.ACTIVE.value
        await self.c.audit.append(session, event_type="auth.mfa_verified", actor=user.user_id, actor_type="user",
                                  subject=user.user_id, detail={"sid": claims["sid"], "step_up": True})
        access = self._encode({"sub": user.user_id, "sid": claims["sid"], "typ": ACCESS_TYP, "mfa": True},
                              timedelta(minutes=self.c.settings.IAM_ACCESS_TOKEN_MINUTES))
        return {"access_token": access, "token_type": "bearer", "mfa_verified": True}

    async def claim(self, session, event_id: int, claim_token: str) -> LoginOutcome:
        event = await session.get(AccessEvent, event_id)
        if event is None or event.kind != "login" or not event.claim_hash:
            raise NotFound("Unknown login")
        if hashlib.sha256(claim_token.encode()).hexdigest() != event.claim_hash:
            raise Forbidden("Invalid claim token")
        await self.expire_if_due(session, event)
        if event.status == ApprovalStatus.PENDING.value:
            return LoginOutcome("pending_approval", LoginDecision.HOLD, event.id, message="Still waiting for analyst")
        if event.status != ApprovalStatus.APPROVED.value:
            return LoginOutcome("denied", LoginDecision.DENY, event.id, message=f"Login {event.status}")
        if event.claimed:
            raise Conflict("Login already claimed")
        user = await session.get(OrgUser, event.user_id)
        if user is None or user.account_state in (AccountState.SUSPENDED.value, AccountState.TERMINATED.value):
            return LoginOutcome("denied", LoginDecision.DENY, event.id, message="Account is not active")
        tokens = await self._open_session(user, mfa=False, device=event.device_id, ip=event.ip)
        event.claimed, event.session_id = True, tokens["session_id"]
        await record_login(session, user, event.ts, event.device_id, event.ip)
        if event.lat is not None and event.lon is not None:
            await self.c.last_login.set(user.user_id, event.ts.replace(tzinfo=timezone.utc).timestamp(), event.lat, event.lon)
        await self.c.audit.append(session, event_type="auth.login_claimed", actor=user.user_id, actor_type="user",
                                  subject=user.user_id, detail={"event_id": event.id})
        return LoginOutcome("authenticated", LoginDecision.ALLOW, event.id, tokens)

    async def expire_if_due(self, session, event: AccessEvent) -> bool:
        if event.status == ApprovalStatus.PENDING.value and event.expires_at and event.expires_at <= utcnow():
            await self._expire(session, event)
            return True
        return False

    async def _expire(self, session, event: AccessEvent) -> None:
        event.status = ApprovalStatus.EXPIRED.value
        event.decision = LoginDecision.DENY.value
        event.resolved_by, event.resolved_at = "system:timeout", utcnow()
        await self.c.pending.remove(event.id)
        await self.c.audit.append(
            session, event_type="auth.approval_expired", subject=event.user_id, rule="auto_deny_timeout",
            detail={"event_id": event.id, "kind": event.kind, "activity": event.activity})
        await self.c.emit("login.resolved", event_dict(event))

    async def expire_due(self, session) -> int:
        """Auto-deny held logins/actions that nobody resolved in time."""
        n = 0
        for event_id in await self.c.pending.due(utcnow().replace(tzinfo=timezone.utc).timestamp()):
            event = await session.get(AccessEvent, event_id)
            if event is None or event.status != ApprovalStatus.PENDING.value:
                await self.c.pending.remove(event_id)
                continue
            await self._expire(session, event)
            n += 1
        return n
