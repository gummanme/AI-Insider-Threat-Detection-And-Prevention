"""Enforcement: executes, stages, approves, rejects and undoes prevention actions.

Safeguards implemented here:
  * analysts can never act on their own account (`Operator.org_user_id`)
  * executive / admin accounts need two distinct human approvers
  * automatic disruptive actions are rate-limited; over the limit they are staged instead
  * suspension is never automatic: it is staged for a soc_lead with a countdown
  * every action stores its previous state and can be undone
"""
from __future__ import annotations

import time
from datetime import timedelta
from typing import Any

import structlog
from sqlalchemy import func, select

from backend.app.application.iam.enforcement_adapter import EnforcementContext
from backend.app.application.iam.policy_engine import PlannedAction
from backend.app.application.iam.serializers import action_dict, alert_dict
from backend.app.domain.iam.clock import utcnow
from backend.app.domain.iam.entities import Conflict, Forbidden, NotFound, Operator, SYSTEM_ACTOR
from backend.app.domain.iam.enums import (
    DISRUPTIVE_ACTIONS, AccountState, ActionStatus, ActionType, AlertStatus, Severity, SocRole,
)
from backend.app.infrastructure.iam.container import IamContainer
from backend.app.infrastructure.iam.db_models import (
    ActionApproval, EnforcementAction, FalsePositiveFeedback, OrgUser, SocAlert, UserBaseline, UserRestriction,
)

logger = structlog.get_logger("app.iam.enforcement")

# Actions that don't take anything away from the user, so they never need extra sign-off.
NON_BLOCKING = frozenset({ActionType.MONITOR, ActionType.NOTIFY_ANALYST})
_DEVICE_ACTIONS = frozenset({ActionType.BLOCK_DEVICE, ActionType.HOLD_DEVICE_LOGINS})


class EnforcementService:
    def __init__(self, container: IamContainer) -> None:
        self.c = container

    # ----------------------------------------------------------------- policy helpers
    @property
    def _sg(self):
        return self.c.policies.response.safeguards

    def is_privileged(self, user: OrgUser) -> bool:
        return user.is_privileged or user.job_role in self._sg.two_person.privileged_job_roles

    def required_role(self, action_type: ActionType, severity: str | None) -> SocRole:
        rr = self._sg.required_role
        role = SocRole(rr.get(action_type.value, rr.get("default", "soc_analyst")))
        if severity == Severity.CRITICAL.value and action_type not in NON_BLOCKING:
            crit = SocRole(self._sg.critical_requires)
            if crit.rank > role.rank:
                role = crit
        return role

    async def _device_for(self, session, user_id: str, alert: SocAlert | None) -> str | None:
        if alert is not None and alert.device:
            return alert.device
        base = await session.get(UserBaseline, user_id)
        if base is not None and base.known_devices:
            return base.known_devices[0]
        return None

    async def _already_active(self, session, user_id: str, ptype: ActionType, params: dict[str, Any]) -> EnforcementAction | None:
        rows = (await session.execute(select(EnforcementAction).where(
            EnforcementAction.user_id == user_id, EnforcementAction.action_type == ptype.value,
            EnforcementAction.status.in_([ActionStatus.EXECUTED.value, ActionStatus.PENDING.value])))).scalars().all()
        for row in rows:
            if (row.params or {}) == params:
                return row
        return None

    # -------------------------------------------------------------------- creation
    async def _create(self, session, *, user: OrgUser, ptype: ActionType, params: dict[str, Any], rule: str,
                      reason: str, automatic: bool, requested_by: str, alert: SocAlert | None,
                      approvals: int, required_role: SocRole) -> EnforcementAction:
        pending = approvals > 0
        action = EnforcementAction(
            alert_id=alert.id if alert else None, user_id=user.user_id, action_type=ptype.value, params=params,
            status=ActionStatus.PENDING.value if pending else ActionStatus.EXECUTED.value,
            automatic=automatic, rule=rule, reason=reason, requested_by=requested_by,
            requires_approvals=approvals, required_role=required_role.value,
            expires_at=utcnow() + timedelta(seconds=self._sg.suspension_confirm_ttl_seconds) if pending else None,
        )
        session.add(action)
        await session.flush()
        return action

    async def _execute(self, session, action: EnforcementAction, *, actor: str, actor_type: str,
                       alert: SocAlert | None = None) -> EnforcementAction:
        ctx = EnforcementContext(session, action.id, action.user_id, dict(action.params or {}))
        ptype = ActionType(action.action_type)
        try:
            result = await self.c.adapter.apply(ptype, ctx)
        except Exception as exc:                       # adapter failure must not lose the audit trail
            logger.error("enforcement failed", action_id=action.id, type=action.action_type, error=str(exc))
            action.status = ActionStatus.FAILED.value
            action.result = {"error": str(exc)}
            await self.c.audit.append(
                session, event_type="enforcement.failed", actor=actor, actor_type=actor_type,
                subject=action.user_id, detail={"action_id": action.id, "type": action.action_type, "error": str(exc)},
                automatic=action.automatic, alert_id=action.alert_id, rule=action.rule)
            await self.c.emit("action.updated", action_dict(action))
            return action
        action.previous_state = result.previous_state
        action.result = result.detail
        action.status = ActionStatus.EXECUTED.value
        action.executed_at = utcnow()
        if ptype in DISRUPTIVE_ACTIONS and action.automatic and actor == SYSTEM_ACTOR:
            await self.c.rate_limiter.hit(f"{action.id}:{time.time()}")
        if alert is not None and not action.automatic and ptype != ActionType.NOTIFY_ANALYST:
            alert.status = AlertStatus.CONTAINED.value
            await self.c.emit("alert.updated", alert_dict(alert))
        await self.c.audit.append(
            session, event_type="enforcement.executed", actor=actor, actor_type=actor_type,
            subject=action.user_id, automatic=action.automatic, alert_id=action.alert_id, rule=action.rule,
            detail={"action_id": action.id, "type": action.action_type, "params": action.params,
                    "result": action.result, "reason": action.reason, "requested_by": action.requested_by})
        await self.c.emit("action.updated", action_dict(action))
        logger.info("action executed", action_id=action.id, type=action.action_type, user=action.user_id,
                    automatic=action.automatic)
        return action

    # --------------------------------------------------------------- automatic path
    async def dispatch_planned(self, session, planned: list[PlannedAction], user: OrgUser,
                               alert: SocAlert) -> list[EnforcementAction]:
        """Turn policy output into executed or staged actions. Called by alert ingestion."""
        created: list[EnforcementAction] = []
        privileged = self.is_privileged(user)
        rl = self._sg.rate_limit
        for plan in planned:
            params = dict(plan.params)
            if plan.type in _DEVICE_ACTIONS and "device_id" not in params:
                dev = await self._device_for(session, user.user_id, alert)
                if dev is None:
                    logger.warning("no device for device action", user=user.user_id, type=plan.type.value)
                    continue
                params["device_id"] = dev
            if await self._already_active(session, user.user_id, plan.type, params):
                continue

            required = self.required_role(plan.type, alert.severity)
            approvals, note = 0, ""
            if privileged and plan.type not in NON_BLOCKING:
                approvals, note = 2, "two-person rule: privileged account"
            elif plan.confirm:
                approvals, note = 1, "requires analyst confirmation"
            elif plan.type in DISRUPTIVE_ACTIONS and await self.c.rate_limiter.count(rl.window_seconds) >= rl.max_auto_disruptive:
                approvals, note = 1, "auto-action rate limit reached; staged for analyst"
                await self.c.audit.append(
                    session, event_type="safeguard.rate_limited", subject=user.user_id, alert_id=alert.id,
                    rule=plan.rule, detail={"type": plan.type.value, "limit": rl.max_auto_disruptive,
                                            "window_seconds": rl.window_seconds})
            reason = f"{alert.threat_type} (risk {alert.user_risk_after:.0f})" + (f" - {note}" if note else "")
            action = await self._create(
                session, user=user, ptype=plan.type, params=params, rule=plan.rule, reason=reason,
                automatic=True, requested_by=SYSTEM_ACTOR, alert=alert, approvals=approvals, required_role=required)
            if approvals:
                await self.c.audit.append(
                    session, event_type="enforcement.pending", subject=user.user_id, alert_id=alert.id, rule=plan.rule,
                    detail={"action_id": action.id, "type": plan.type.value, "approvals_needed": approvals,
                            "required_role": required.value, "expires_at": action.expires_at, "note": note})
                await self.c.emit("action.pending", action_dict(action, alert))
            else:
                await self._execute(session, action, actor=SYSTEM_ACTOR, actor_type="system", alert=alert)
            created.append(action)
        return created

    # ----------------------------------------------------------------- manual path
    @staticmethod
    def _no_self_action(operator: Operator, target_user: str) -> None:
        if operator.org_user_id and operator.org_user_id == target_user:
            raise Forbidden("Analysts cannot take action on their own account")

    async def _get_user(self, session, user_id: str) -> OrgUser:
        user = await session.get(OrgUser, user_id)
        if user is None:
            raise NotFound(f"Unknown user {user_id}")
        return user

    async def request(self, session, operator: Operator, ptype: ActionType, user_id: str, *,
                      alert_id: int | None = None, params: dict[str, Any] | None = None,
                      note: str = "") -> EnforcementAction:
        """Dashboard button -> action. Executes now, or stages it when sign-off is needed."""
        self._no_self_action(operator, user_id)
        user = await self._get_user(session, user_id)
        alert = await session.get(SocAlert, alert_id) if alert_id else None
        if alert_id and alert is None:
            raise NotFound(f"Unknown alert {alert_id}")
        if alert is not None and alert.user_id != user_id:
            raise Conflict("Alert belongs to a different user")
        params = dict(params or {})
        if ptype in _DEVICE_ACTIONS and "device_id" not in params:
            dev = await self._device_for(session, user_id, alert)
            if dev is None:
                raise Conflict("No device known for this user; supply device_id")
            params["device_id"] = dev

        needed = self.required_role(ptype, alert.severity if alert else None)
        has_rank = operator.rank >= needed.rank
        two_person = self.is_privileged(user) and ptype not in NON_BLOCKING
        approvals = 2 if two_person else (0 if has_rank else 1)
        rule = f"manual:{operator.username}"
        reason = note or (f"{alert.threat_type}" if alert else "analyst action")
        action = await self._create(
            session, user=user, ptype=ptype, params=params, rule=rule, reason=reason, automatic=False,
            requested_by=operator.username, alert=alert, approvals=approvals, required_role=needed)

        if approvals == 0:
            return await self._execute(session, action, actor=operator.username, actor_type="analyst", alert=alert)

        if has_rank:   # requester's own sign-off counts as the first of two
            session.add(ActionApproval(action_id=action.id, approver=operator.username,
                                       approver_role=operator.role.value, decision="approve"))
        why = "two-person rule: privileged account" if two_person else f"needs {needed.value}"
        await self.c.audit.append(
            session, event_type="enforcement.pending", actor=operator.username, actor_type="analyst",
            subject=user_id, automatic=False, alert_id=action.alert_id, rule=rule,
            detail={"action_id": action.id, "type": ptype.value, "approvals_needed": approvals,
                    "required_role": needed.value, "why": why, "expires_at": action.expires_at})
        await self.c.emit("action.pending", action_dict(action, alert))
        return action

    async def _load_action(self, session, action_id: int) -> EnforcementAction:
        action = await session.get(EnforcementAction, action_id)
        if action is None:
            raise NotFound(f"Unknown action {action_id}")
        return action

    async def approve(self, session, operator: Operator, action_id: int) -> EnforcementAction:
        action = await self._load_action(session, action_id)
        if action.status != ActionStatus.PENDING.value:
            raise Conflict(f"Action is {action.status}, not pending")
        self._no_self_action(operator, action.user_id)
        if operator.rank < SocRole(action.required_role).rank:
            raise Forbidden(f"Approving this action requires {action.required_role}")
        seen = (await session.execute(select(ActionApproval.approver).where(
            ActionApproval.action_id == action.id, ActionApproval.decision == "approve"))).scalars().all()
        if operator.username in seen:
            raise Conflict("You have already approved this action; a different person must approve it")
        session.add(ActionApproval(action_id=action.id, approver=operator.username,
                                   approver_role=operator.role.value, decision="approve"))
        await session.flush()
        count = len(set(seen) | {operator.username})
        await self.c.audit.append(
            session, event_type="enforcement.approved", actor=operator.username, actor_type="analyst",
            subject=action.user_id, automatic=False, alert_id=action.alert_id, rule=action.rule,
            detail={"action_id": action.id, "approvals": count, "needed": action.requires_approvals})
        alert = await session.get(SocAlert, action.alert_id) if action.alert_id else None
        if count >= action.requires_approvals:
            action.expires_at = None
            return await self._execute(session, action, actor=operator.username, actor_type="analyst", alert=alert)
        await self.c.emit("action.updated", action_dict(action, alert) | {"approvals": count})
        return action

    async def reject(self, session, operator: Operator, action_id: int, note: str = "") -> EnforcementAction:
        action = await self._load_action(session, action_id)
        if action.status != ActionStatus.PENDING.value:
            raise Conflict(f"Action is {action.status}, not pending")
        self._no_self_action(operator, action.user_id)
        action.status = ActionStatus.REJECTED.value
        action.result = {"rejected_by": operator.username, "note": note}
        session.add(ActionApproval(action_id=action.id, approver=operator.username,
                                   approver_role=operator.role.value, decision="reject"))
        await self.c.audit.append(
            session, event_type="enforcement.rejected", actor=operator.username, actor_type="analyst",
            subject=action.user_id, automatic=False, alert_id=action.alert_id, rule=action.rule,
            detail={"action_id": action.id, "type": action.action_type, "note": note})
        await self.c.emit("action.updated", action_dict(action))
        return action

    async def undo(self, session, operator: Operator, action_id: int, note: str = "") -> EnforcementAction:
        action = await self._load_action(session, action_id)
        if action.status != ActionStatus.EXECUTED.value:
            raise Conflict(f"Only executed actions can be undone (this one is {action.status})")
        self._no_self_action(operator, action.user_id)
        if operator.rank < SocRole(action.required_role).rank:
            raise Forbidden(f"Undoing this action requires {action.required_role}")
        await self._revert(session, action, actor=operator.username, actor_type="analyst", note=note)
        return action

    async def _revert(self, session, action: EnforcementAction, *, actor: str, actor_type: str, note: str = "") -> None:
        ctx = EnforcementContext(session, action.id, action.user_id, dict(action.params or {}))
        detail = await self.c.adapter.revert(ActionType(action.action_type), ctx, action.previous_state or {})
        action.status = ActionStatus.UNDONE.value
        action.undone_at = utcnow()
        action.undone_by = actor
        action.result = {**(action.result or {}), "undo": detail, "undo_note": note}
        await self.c.audit.append(
            session, event_type="enforcement.undone", actor=actor, actor_type=actor_type, subject=action.user_id,
            automatic=False, alert_id=action.alert_id, rule=action.rule,
            detail={"action_id": action.id, "type": action.action_type, "undo": detail, "note": note})
        await self.c.emit("action.updated", action_dict(action))

    # --------------------------------------------------------------- false positives
    async def mark_false_positive(self, session, operator: Operator, alert_id: int, note: str = "",
                                  undo_actions: bool = True) -> dict[str, Any]:
        alert = await session.get(SocAlert, alert_id)
        if alert is None:
            raise NotFound(f"Unknown alert {alert_id}")
        self._no_self_action(operator, alert.user_id)
        needed = self.required_role(ActionType.MONITOR, alert.severity)
        if operator.rank < needed.rank:
            raise Forbidden(f"Critical alerts need {needed.value}")
        if alert.status == AlertStatus.DISMISSED.value:
            raise Conflict("Alert is already marked as a false positive")
        user = await session.get(OrgUser, alert.user_id)

        rows = (await session.execute(select(EnforcementAction).where(EnforcementAction.alert_id == alert.id))).scalars().all()
        rejected, undone, skipped = [], [], []
        if undo_actions:
            for row in rows:
                if row.status == ActionStatus.PENDING.value:
                    row.status = ActionStatus.REJECTED.value
                    row.result = {"rejected_by": operator.username, "note": "alert marked false positive"}
                    rejected.append(row.id)
                elif row.status == ActionStatus.EXECUTED.value and row.automatic:
                    if operator.rank >= SocRole(row.required_role).rank:
                        await self._revert(session, row, actor=operator.username, actor_type="analyst",
                                           note="alert marked false positive")
                        undone.append(row.id)
                    else:
                        skipped.append(row.id)

        before = await self.c.risk.current(alert.user_id)
        after = await self.c.risk.forgive(alert.user_id, alert.risk_score * 0.5)
        from backend.app.application import risk_history  # noqa: PLC0415
        await risk_history.record(session, user_id=alert.user_id, ts=utcnow(), before=before, after=after,
                                  cause="false_positive", alert=alert, actor=operator.username)
        alert.status = AlertStatus.DISMISSED.value
        session.add(FalsePositiveFeedback(
            alert_id=alert.id, user_id=alert.user_id, threat_type=alert.threat_type, label="false_positive",
            analyst=operator.username, note=note,
            features={
                "alert": {"threat_type": alert.threat_type, "severity": alert.severity, "risk_score": alert.risk_score,
                          "timestamp": alert.ts.isoformat(), "source_ip": alert.source_ip, "device": alert.device,
                          "location": alert.location, "indicators": alert.indicators, "model": alert.model,
                          "confidence": alert.confidence},
                "model_features": alert.features,
                "user": {"job_role": user.job_role if user else None, "department": user.department if user else None,
                         "functional_unit": user.functional_unit if user else None},
                "risk_before": before, "risk_after": after,
            }))
        await self.c.audit.append(
            session, event_type="alert.false_positive", actor=operator.username, actor_type="analyst",
            subject=alert.user_id, automatic=False, alert_id=alert.id, rule="manual:false_positive",
            detail={"threat_type": alert.threat_type, "rejected": rejected, "undone": undone,
                    "skipped_needs_higher_role": skipped, "risk_before": before, "risk_after": after, "note": note})
        await self.c.emit("alert.updated", alert_dict(alert))
        return {"alert": alert_dict(alert), "rejected_actions": rejected, "undone_actions": undone,
                "skipped_actions": skipped, "user_risk": after}

    # ------------------------------------------------------------------- housekeeping
    async def expire_pending(self, session) -> int:
        now = utcnow()
        rows = (await session.execute(select(EnforcementAction).where(
            EnforcementAction.status == ActionStatus.PENDING.value,
            EnforcementAction.expires_at.is_not(None), EnforcementAction.expires_at <= now))).scalars().all()
        for row in rows:
            row.status = ActionStatus.EXPIRED.value
            row.result = {"expired_at": now.isoformat()}
            await self.c.audit.append(
                session, event_type="enforcement.expired", subject=row.user_id, alert_id=row.alert_id, rule=row.rule,
                automatic=True, detail={"action_id": row.id, "type": row.action_type})
            await self.c.emit("action.updated", action_dict(row))
        return len(rows)

    async def restore_expired_lock_states(self, session) -> list[dict[str, Any]]:
        """Phase D2: an account put into `restricted` only by account locks that have all EXPIRED goes back to the
        state the lock replaced. Anything else that still holds the account (an active restrict_resources, an
        unexpired lock, a suspension) leaves it as it is. Idempotent; every restoration is audited.
        It never touches risk scores, other restrictions or the enforcement actions' status."""
        now = utcnow()
        users = (await session.execute(select(OrgUser).where(
            OrgUser.account_state == AccountState.RESTRICTED.value))).scalars().all()
        restored: list[dict[str, Any]] = []
        for user in users:
            acts = (await session.execute(select(EnforcementAction).where(
                EnforcementAction.user_id == user.user_id,
                EnforcementAction.status == ActionStatus.EXECUTED.value).order_by(EnforcementAction.id))).scalars().all()
            setters = [a for a in acts if (a.previous_state or {}).get("state_changed")
                       and (a.previous_state or {}).get("set_state") == AccountState.RESTRICTED.value]
            if not setters:
                continue                      # restricted for a reason this rule does not own: leave it
            holding = []
            for a in setters:
                if a.action_type != ActionType.LOCK_ACCOUNT.value:
                    holding.append(a.id)
                    continue
                rids = (a.previous_state or {}).get("restriction_ids") or []
                rows = (await session.execute(select(UserRestriction).where(UserRestriction.id.in_(rids)))).scalars().all() if rids else []
                expired = bool(rows) and all((not r.active) and r.expires_at is not None and r.expires_at <= now for r in rows)
                if not expired:
                    holding.append(a.id)
            if holding:
                continue
            last = setters[-1]
            back_to = (last.previous_state or {}).get("account_state") or AccountState.ACTIVE.value
            user.account_state = back_to
            for a in setters:
                a.result = {**(a.result or {}), "lock_expired_state_restored_at": now.isoformat()}
            item = {"user": user.user_id, "from": AccountState.RESTRICTED.value, "to": back_to,
                    "expired_lock_actions": [a.id for a in setters]}
            await self.c.audit.append(session, event_type="enforcement.lock_expired", subject=user.user_id,
                                      rule="lock_expiry", automatic=True, detail=item)
            restored.append(item)
            logger.info("expired lock: account state restored", **item)
        return restored

    async def count_executed(self, session) -> int:
        return int((await session.execute(select(func.count()).select_from(EnforcementAction).where(
            EnforcementAction.status == ActionStatus.EXECUTED.value))).scalar_one())
