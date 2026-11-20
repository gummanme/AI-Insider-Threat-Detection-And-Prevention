"""POST /authz/check: loads the subject, evaluates policy, logs every decision."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import structlog
from sqlalchemy import select

from backend.app.application.iam.authz_engine import AuthzResult, AuthzSubject, evaluate, resolve_resource
from backend.app.application.iam.serializers import event_dict
from backend.app.domain.iam.clock import to_naive_utc, utcnow
from backend.app.domain.iam.entities import Forbidden, NotFound, Operator
from backend.app.domain.iam.enums import ApprovalStatus
from backend.app.infrastructure.iam.container import IamContainer
from backend.app.infrastructure.iam.db_models import (
    AccessEvent, AuthzDecision, Device, OrgUser, OrgUserRole, UserBaseline, UserRestriction,
)

logger = structlog.get_logger("app.iam.authz")


class AuthzService:
    def __init__(self, container: IamContainer) -> None:
        self.c = container

    async def active_roles(self, session, user: OrgUser, now: datetime) -> set[str]:
        roles = set(self.c.policies.authz.roles_for_job(user.job_role))
        rows = (await session.execute(select(OrgUserRole).where(
            OrgUserRole.user_id == user.user_id, OrgUserRole.revoked.is_(False)))).scalars().all()
        for r in rows:
            if r.expires_at is None or r.expires_at > now:
                roles.add(r.role)
        return roles

    async def _subject(self, session, user: OrgUser, now: datetime, context: dict[str, Any],
                       action: str, resource: str) -> AuthzSubject:
        base = await session.get(UserBaseline, user.user_id)
        restr = (await session.execute(select(UserRestriction).where(
            UserRestriction.user_id == user.user_id, UserRestriction.active.is_(True)))).scalars().all()
        live = [(r.kind, dict(r.value or {})) for r in restr if r.expires_at is None or r.expires_at > now]
        device = await session.get(Device, context["device_id"]) if context.get("device_id") else None
        mfa = False
        if context.get("session_id"):
            data = await self.c.sessions.get(str(context["session_id"]))
            mfa = bool(data and data.get("mfa") == "1")
        approved = False
        if context.get("approval_id"):
            ev = await session.get(AccessEvent, int(context["approval_id"]))
            approved = bool(ev and ev.user_id == user.user_id and ev.kind == "action" and ev.resource == resource
                            and ev.activity == action and ev.status == ApprovalStatus.APPROVED.value and not ev.claimed)
            if approved:
                ev.claimed = True
        return AuthzSubject(
            user_id=user.user_id, account_state=user.account_state, job_role=user.job_role,
            functional_unit=user.functional_unit, department=user.department,
            risk=await self.c.risk.current(user.user_id, now),
            roles=await self.active_roles(session, user, now), restrictions=live,
            device_trust=device.trust if device else ("trusted" if not context.get("device_id") else "unknown"),
            device_blocked=bool(device and device.blocked), session_mfa=mfa,
            work_start_hour=base.work_start_hour if base else 7, work_end_hour=base.work_end_hour if base else 19,
            approved_hold=approved,
        )

    async def check(self, session, user_id: str, action: str, resource: str,
                    context: dict[str, Any] | None = None) -> dict[str, Any]:
        context = dict(context or {})
        now = utcnow()
        if context.get("timestamp"):
            parsed = datetime.fromisoformat(str(context["timestamp"]).replace("Z", "+00:00"))
            now = to_naive_utc(parsed) or now
        user = await session.get(OrgUser, user_id)
        approval_id = None
        if user is None:
            result, risk = AuthzResult("deny", "Unknown user", "unknown_user"), 0.0
        else:
            subject = await self._subject(session, user, now, context, action, resource)
            result = evaluate(self.c.policies.authz, subject, action, resource, now, context)
            risk = subject.risk
            if result.decision == "hold":
                ttl = self.c.policies.authz.cross_department.hold_ttl_seconds
                ev = AccessEvent(
                    kind="action", user_id=user_id, ts=now, activity=action, resource=resource,
                    ip=str(context.get("ip", "")), device_id=str(context.get("device_id", "")), decision="hold",
                    reasons=[{"code": "cross_department", "text": result.reason, "weight": 0}], flagged=True,
                    status=ApprovalStatus.PENDING.value, risk_at_decision=risk,
                    expires_at=utcnow() + timedelta(seconds=ttl))
                session.add(ev)
                await session.flush()
                approval_id = ev.id
                await self.c.pending.add(ev.id, ev.expires_at.replace(tzinfo=timezone.utc).timestamp(), ttl)
                await self.c.emit("login.pending", event_dict(ev))
            elif result.decision in ("deny", "step_up") and result.rule not in ("unknown_action",):
                ev = AccessEvent(
                    kind="action", user_id=user_id, ts=now, activity=action, resource=resource,
                    ip=str(context.get("ip", "")), device_id=str(context.get("device_id", "")),
                    decision=result.decision,
                    reasons=[{"code": result.rule, "text": result.reason, "weight": 0}], flagged=True,
                    status=ApprovalStatus.DENIED.value if result.decision == "deny" else ApprovalStatus.AUTO.value,
                    risk_at_decision=risk, resolved_by="system", resolved_at=utcnow())
                session.add(ev)
                await session.flush()
                await self.c.emit("login.flagged", event_dict(ev))

        session.add(AuthzDecision(
            ts=utcnow(), user_id=user_id, action=action, resource=resource, decision=result.decision,
            reason=result.reason, rule=result.rule, risk=risk, context={k: v for k, v in context.items() if k != "access_token"}))
        await self.c.audit.append(
            session, event_type="authz.decision", actor=user_id, actor_type="user", subject=user_id,
            rule=result.rule, detail={"action": action, "resource": resource, "decision": result.decision,
                                      "reason": result.reason, "risk": risk, "approval_id": approval_id})
        if result.decision == "deny" and result.rule.startswith(("restriction", "abac", "rbac", "scope")):
            await self.c.emit("authz.denied", {"user": user_id, "action": action, "resource": resource,
                                               "reason": result.reason, "time": now.isoformat() + "Z"})
        out = {"allow": result.allow, "decision": result.decision, "reason": result.reason, "rule": result.rule,
               "risk": risk, "user": user_id, "action": action, "resource": resource}
        if result.decision == "step_up":
            out["challenge"] = "mfa"
        if approval_id:
            out["approval_id"] = approval_id
        return out

    async def elevate(self, session, operator: Operator, user_id: str, role: str, minutes: int, reason: str) -> OrgUserRole:
        """Just-in-time elevation: privileged roles are granted with an expiry."""
        cfg = self.c.policies.authz.jit_roles.get(role)
        if cfg is None:
            raise NotFound(f"'{role}' is not a JIT-elevatable role")
        if operator.org_user_id == user_id:
            raise Forbidden("You cannot elevate your own account")
        user = await session.get(OrgUser, user_id)
        if user is None:
            raise NotFound(f"Unknown user {user_id}")
        if user.account_state in ("suspended", "terminated"):
            raise Forbidden(f"Account is {user.account_state}")
        minutes = max(1, min(minutes, int(cfg.get("max_minutes", 60))))
        row = OrgUserRole(user_id=user_id, role=role, jit=True, granted_by=operator.username, reason=reason,
                          expires_at=utcnow() + timedelta(minutes=minutes))
        session.add(row)
        await session.flush()
        await self.c.audit.append(
            session, event_type="authz.jit_granted", actor=operator.username, actor_type="analyst", subject=user_id,
            automatic=False, detail={"role": role, "minutes": minutes, "reason": reason, "expires_at": row.expires_at})
        return row
