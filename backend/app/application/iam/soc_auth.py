"""Authentication for SOC dashboard operators (soc_analyst / soc_lead / admin).

Phase D3.1: server-side sessions.
  * Sign-in creates a session in Redis (SocSessionStore); access and refresh tokens carry its id (`sid`).
  * Every HTTP request (`authenticate`) requires the session to exist, the operator to exist and be active, and the
    operator's CURRENT role to equal the role the session was created with. Deactivation or any role change therefore
    ends the session on the next request; the operator signs in again (audited as soc.session_revoked).
    Role and employee identity used for authorisation come from the database, not from the token.
  * Refresh rotates: each refresh issues a new refresh token and invalidates the previous one. Presenting a refresh
    token that was already used means it was copied: the whole session is revoked (soc.refresh_reuse).
  * Logout revokes the session server-side (soc.logout); its access and refresh tokens stop working at once.
  * Tokens issued before D3.1 have no `sid` and are refused.
Phase D3.2: the WebSocket authenticates with single-use tickets (`issue_ws_ticket` + soc.py `/ws`), never with
tokens in the URL.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

from backend.app.application.iam.iam_auth import Unauthorized, guard_attempts, verify_password
from backend.app.domain.iam.entities import Operator
from backend.app.domain.iam.enums import SocRole
from backend.app.infrastructure.iam.container import IamContainer
from backend.app.infrastructure.iam.db_models import SocOperator

SOC_ACCESS = "soc_access"
SOC_REFRESH = "soc_refresh"


class SocAuthService:
    def __init__(self, container: IamContainer) -> None:
        self.c = container

    # ---------------------------------------------------------------- token issuing
    def _encode(self, op: SocOperator, typ: str, ttl: timedelta, sid: str, jti: str) -> str:
        now = datetime.now(timezone.utc)
        return jwt.encode({
            "sub": op.username, "role": op.role, "org": op.org_user_id, "typ": typ, "sid": sid, "jti": jti,
            "iat": int(now.timestamp()), "exp": int((now + ttl).timestamp()),
        }, self.c.settings.SECRET_KEY, algorithm="HS256")

    def _pair(self, op: SocOperator, sid: str, refresh_jti: str) -> dict[str, Any]:
        s = self.c.settings
        return {
            "access_token": self._encode(op, SOC_ACCESS, timedelta(minutes=s.ACCESS_TOKEN_EXPIRE_MINUTES), sid,
                                         uuid.uuid4().hex),
            "refresh_token": self._encode(op, SOC_REFRESH, timedelta(days=s.REFRESH_TOKEN_EXPIRE_DAYS), sid, refresh_jti),
            "token_type": "bearer",
            "expires_in": s.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            "operator": {"username": op.username, "name": op.display_name or op.username, "role": op.role},
        }

    async def _new_session(self, op: SocOperator) -> tuple[str, dict[str, Any]]:
        sid, rjti = uuid.uuid4().hex, uuid.uuid4().hex
        ttl = int(timedelta(days=self.c.settings.REFRESH_TOKEN_EXPIRE_DAYS).total_seconds())
        await self.c.soc_sessions.create(sid, op.username, op.role, rjti, ttl)
        return sid, self._pair(op, sid, rjti)

    # ---------------------------------------------------------------- sign-in
    async def login(self, session, username: str, password: str) -> dict[str, Any]:
        key = f"soc:{username}"
        await guard_attempts(self.c, session, key, actor=username, actor_type="analyst")
        op = await session.get(SocOperator, username)
        if op is None or not op.is_active or not verify_password(password, op.password_hash):
            failures = await self.c.auth_throttle.fail(key)
            await self.c.audit.append(session, event_type="soc.login_failed", actor=username, actor_type="analyst",
                                      subject=username, automatic=False, detail={"failed_attempts": failures})
            raise Unauthorized("Invalid username or password")
        await self.c.auth_throttle.clear(key)
        sid, tokens = await self._new_session(op)
        await self.c.audit.append(session, event_type="soc.login", actor=username, actor_type="analyst",
                                  subject=username, automatic=False, detail={"role": op.role, "session": sid[:8]})
        return tokens

    DEMO_USERS = {"soc_analyst": "analyst1", "soc_lead": "lead1", "admin": "admin1"}

    async def demo_login(self, session, role: str) -> dict[str, Any]:
        """Passwordless sign-in for demos. Only reachable when SOC_DEMO_AUTOLOGIN is on (never in production)."""
        username = self.DEMO_USERS.get(role)
        op = await session.get(SocOperator, username) if username else None
        if op is None or not op.is_active:
            raise Unauthorized("Demo operator is not available")
        sid, tokens = await self._new_session(op)
        await self.c.audit.append(session, event_type="soc.demo_login", actor=op.username, actor_type="analyst",
                                  subject=op.username, automatic=False, detail={"role": op.role, "session": sid[:8]})
        return tokens

    # ---------------------------------------------------------------- session checks
    async def _revoke(self, session, sid: str, username: str, why: str) -> None:
        """Revoke and audit. Uses its own write unit (joins the caller's if it already is one), because ordinary
        requests authenticate inside a read-only unit and must still leave the audit record."""
        if await self.c.soc_sessions.revoke(sid):
            async with self.c.write() as ws:
                await self.c.audit.append(ws, event_type="soc.session_revoked", actor="system", actor_type="system",
                                          subject=username, automatic=True, detail={"session": sid[:8], "reason": why})

    async def authenticate(self, session, token: str) -> Operator:
        """Access token -> Operator, enforced against the server-side session and the operator's current record."""
        claims = self.decode(token, SOC_ACCESS)
        sid = claims.get("sid")
        if not sid:
            raise Unauthorized("Session token from before server-side sessions; sign in again")
        return await self.check_session(session, sid, claims.get("sub"))

    async def check_session(self, session, sid: str, username: str | None) -> Operator:
        """The session must exist and belong to `username`; the operator must be active with the session's role."""
        data = await self.c.soc_sessions.get(sid)
        if data is None or not username or data.get("username") != username:
            raise Unauthorized("Session has ended; sign in again")
        op = await session.get(SocOperator, username)
        if op is None or not op.is_active:
            await self._revoke(session, sid, username, "operator deactivated")
            raise Unauthorized("Operator is not active")
        if op.role != data.get("role"):
            await self._revoke(session, sid, op.username, f"role changed {data.get('role')} -> {op.role}")
            raise Unauthorized("Your role has changed; sign in again")
        return Operator(username=op.username, role=SocRole(op.role), org_user_id=op.org_user_id)

    async def issue_ws_ticket(self, session, token: str, origin: str | None) -> dict[str, Any]:
        """D3.2: a single-use, 30-second ticket for one WebSocket connection, bound to this session and origin."""
        claims = self.decode(token, SOC_ACCESS)
        op = await self.check_session(session, claims.get("sid"), claims.get("sub"))
        ttl = int(getattr(self.c.settings, "SOC_WS_TICKET_SECONDS", 30))
        ticket = await self.c.ws_tickets.issue(op.username, claims["sid"], origin, ttl)
        return {"ticket": ticket, "expires_in": ttl}

    async def refresh(self, session, refresh_token: str) -> dict[str, Any]:
        claims = self.decode(refresh_token, SOC_REFRESH)
        sid, jti, username = claims.get("sid"), claims.get("jti"), claims.get("sub")
        if not sid:
            raise Unauthorized("Session token from before server-side sessions; sign in again")
        data = await self.c.soc_sessions.get(sid)
        if data is None or data.get("username") != username:
            raise Unauthorized("Session has ended; sign in again")
        if data.get("refresh_jti") != jti:
            # An already-used refresh token was presented again: treat the session as compromised.
            await self.c.soc_sessions.revoke(sid)
            await self.c.audit.append(session, event_type="soc.refresh_reuse", actor=username, actor_type="analyst",
                                      subject=username, automatic=True, detail={"session": sid[:8],
                                                                                "action": "session revoked"})
            raise Unauthorized("Refresh token was already used; session revoked, sign in again")
        op = await session.get(SocOperator, username)
        if op is None or not op.is_active:
            await self._revoke(session, sid, username, "operator deactivated")
            raise Unauthorized("Operator is not active")
        if op.role != data.get("role"):
            await self._revoke(session, sid, username, f"role changed {data.get('role')} -> {op.role}")
            raise Unauthorized("Your role has changed; sign in again")
        new_jti = uuid.uuid4().hex
        if not await self.c.soc_sessions.rotate_refresh(sid, jti, new_jti):
            # lost a race with a concurrent refresh using the same token: same as reuse
            await self.c.soc_sessions.revoke(sid)
            await self.c.audit.append(session, event_type="soc.refresh_reuse", actor=username, actor_type="analyst",
                                      subject=username, automatic=True, detail={"session": sid[:8],
                                                                                "action": "session revoked (concurrent)"})
            raise Unauthorized("Refresh token was already used; session revoked, sign in again")
        await self.c.audit.append(session, event_type="soc.refresh", actor=username, actor_type="analyst",
                                  subject=username, automatic=False, detail={"session": sid[:8]})
        return self._pair(op, sid, new_jti)

    async def logout(self, session, token: str) -> None:
        claims = self.decode(token, SOC_ACCESS)
        sid = claims.get("sid")
        if sid and await self.c.soc_sessions.revoke(sid):
            await self.c.audit.append(session, event_type="soc.logout", actor=claims["sub"], actor_type="analyst",
                                      subject=claims["sub"], automatic=False, detail={"session": sid[:8]})

    # ---------------------------------------------------------------- token decoding
    def decode(self, token: str, typ: str = SOC_ACCESS) -> dict[str, Any]:
        try:
            claims = jwt.decode(token, self.c.settings.SECRET_KEY, algorithms=["HS256"])
        except jwt.ExpiredSignatureError as exc:
            raise Unauthorized("Token expired") from exc
        except jwt.InvalidTokenError as exc:
            raise Unauthorized("Invalid token") from exc
        if claims.get("typ") != typ:
            raise Unauthorized("Wrong token type")
        return claims

    # D3.2: the claim-only `operator_from_token` was removed; nothing may authenticate from token claims alone.
