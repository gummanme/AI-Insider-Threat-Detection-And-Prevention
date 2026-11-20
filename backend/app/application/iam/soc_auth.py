"""Authentication for SOC dashboard operators (soc_analyst / soc_lead / admin)."""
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

    def _encode(self, op: SocOperator, typ: str, ttl: timedelta) -> str:
        now = datetime.now(timezone.utc)
        return jwt.encode({
            "sub": op.username, "role": op.role, "org": op.org_user_id, "typ": typ, "jti": uuid.uuid4().hex,
            "iat": int(now.timestamp()), "exp": int((now + ttl).timestamp()),
        }, self.c.settings.SECRET_KEY, algorithm="HS256")

    def _tokens(self, op: SocOperator) -> dict[str, Any]:
        s = self.c.settings
        return {
            "access_token": self._encode(op, SOC_ACCESS, timedelta(minutes=s.ACCESS_TOKEN_EXPIRE_MINUTES)),
            "refresh_token": self._encode(op, SOC_REFRESH, timedelta(days=s.REFRESH_TOKEN_EXPIRE_DAYS)),
            "token_type": "bearer",
            "operator": {"username": op.username, "name": op.display_name or op.username, "role": op.role},
        }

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
        await self.c.audit.append(session, event_type="soc.login", actor=username, actor_type="analyst",
                                  subject=username, automatic=False, detail={"role": op.role})
        return self._tokens(op)

    DEMO_USERS = {"soc_analyst": "analyst1", "soc_lead": "lead1", "admin": "admin1"}

    async def demo_login(self, session, role: str) -> dict[str, Any]:
        """Passwordless sign-in for demos. Only reachable when SOC_DEMO_AUTOLOGIN is on (never in production)."""
        username = self.DEMO_USERS.get(role)
        op = await session.get(SocOperator, username) if username else None
        if op is None or not op.is_active:
            raise Unauthorized("Demo operator is not available")
        await self.c.audit.append(session, event_type="soc.demo_login", actor=op.username, actor_type="analyst",
                                  subject=op.username, automatic=False, detail={"role": op.role})
        return self._tokens(op)

    async def refresh(self, session, refresh_token: str) -> dict[str, Any]:
        claims = self.decode(refresh_token, SOC_REFRESH)
        op = await session.get(SocOperator, claims["sub"])
        if op is None or not op.is_active:
            raise Unauthorized("Operator is not active")
        return self._tokens(op)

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

    def operator_from_token(self, token: str) -> Operator:
        claims = self.decode(token)
        return Operator(username=claims["sub"], role=SocRole(claims["role"]), org_user_id=claims.get("org"))
