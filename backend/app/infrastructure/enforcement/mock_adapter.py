"""Mock enforcement adapter: state lives in PostgreSQL + Redis. Used for the prototype/demo."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

import structlog
from sqlalchemy import select, update

from backend.app.application.iam.enforcement_adapter import (
    AdapterResult, EnforcementAdapter, EnforcementContext,
)
from backend.app.domain.iam.clock import utcnow
from backend.app.domain.iam.enums import AccountState, ActionType
from backend.app.infrastructure.iam.db_models import Device, OrgUser, OrgUserRole, UserRestriction
from backend.app.infrastructure.redis.stores import SessionStore

logger = structlog.get_logger("app.iam.enforcement.mock")

_SOFT_STATES = (AccountState.ACTIVE.value, AccountState.STEP_UP_REQUIRED.value)


class MockAdapter(EnforcementAdapter):
    name = "mock"

    def __init__(self, sessions: SessionStore) -> None:
        self.sessions = sessions

    # ------------------------------------------------------------------ helpers
    @staticmethod
    async def _user(ctx: EnforcementContext) -> OrgUser:
        user = await ctx.session.get(OrgUser, ctx.user_id)
        if user is None:
            raise ValueError(f"unknown user {ctx.user_id}")
        return user

    @staticmethod
    async def _add_restriction(ctx: EnforcementContext, kind: str, value: dict[str, Any],
                               expires_minutes: int | None = None) -> int:
        row = UserRestriction(
            user_id=ctx.user_id, kind=kind, value=value, action_id=ctx.action_id,
            expires_at=utcnow() + timedelta(minutes=expires_minutes) if expires_minutes else None,
        )
        ctx.session.add(row)
        await ctx.session.flush()
        return row.id

    @staticmethod
    async def _set_state(user: OrgUser, new_state: AccountState, only_from: tuple[str, ...] | None) -> dict[str, Any]:
        prev = user.account_state
        if only_from is not None and prev not in only_from:
            return {"account_state": prev, "state_changed": False}
        user.account_state = new_state.value
        return {"account_state": prev, "state_changed": True, "set_state": new_state.value}

    @staticmethod
    async def _device(ctx: EnforcementContext) -> Device:
        device_id = ctx.params.get("device_id")
        if not device_id:
            raise ValueError("no device id for this action")
        dev = await ctx.session.get(Device, device_id)
        if dev is None:
            dev = Device(device_id=device_id, owner_user_id=ctx.user_id)
            ctx.session.add(dev)
            await ctx.session.flush()
        return dev

    # -------------------------------------------------------------------- apply
    async def apply(self, action_type: ActionType, ctx: EnforcementContext) -> AdapterResult:
        handler = getattr(self, f"_apply_{action_type.value}", None)
        if handler is None:
            raise NotImplementedError(f"mock adapter has no handler for {action_type.value}")
        prev, detail = await handler(ctx)
        return AdapterResult(previous_state=prev, detail=detail)

    async def _apply_monitor(self, ctx):
        rid = await self._add_restriction(ctx, "step_up", {})
        return {"restriction_ids": [rid]}, {"step_up_on_next_sensitive_action": True}

    async def _apply_restrict_resources(self, ctx):
        user = await self._user(ctx)
        groups = ctx.params.get("groups", ["sensitive"])
        rid = await self._add_restriction(ctx, "denied_group", {"groups": groups})
        prev = {"restriction_ids": [rid]}
        prev.update(await self._set_state(user, AccountState.RESTRICTED, _SOFT_STATES))
        return prev, {"denied_groups": groups}

    async def _apply_block_category(self, ctx):
        category = ctx.params["category"]
        rid = await self._add_restriction(ctx, "blocked_category", {"category": category})
        return {"restriction_ids": [rid]}, {"blocked_category": category}

    async def _apply_time_deny(self, ctx):
        value = {"resource_group": ctx.params["resource_group"], "allow_hours": ctx.params.get("allow_hours", "baseline")}
        rid = await self._add_restriction(ctx, "time_deny", value)
        return {"restriction_ids": [rid]}, value

    async def _apply_revoke_elevated(self, ctx):
        rows = (await ctx.session.execute(select(OrgUserRole).where(
            OrgUserRole.user_id == ctx.user_id, OrgUserRole.jit.is_(True), OrgUserRole.revoked.is_(False)))).scalars().all()
        ids = [r.id for r in rows]
        for r in rows:
            r.revoked = True
        return {"role_ids": ids}, {"revoked_roles": [r.role for r in rows]}

    async def _apply_terminate_sessions(self, ctx):
        snaps = await self.sessions.revoke_all(ctx.user_id)
        return {"sessions": snaps}, {"sessions_terminated": len(snaps)}

    async def _apply_force_mfa(self, ctx):
        user = await self._user(ctx)
        flags = await self.sessions.set_mfa_all(ctx.user_id, False)
        prev: dict[str, Any] = {"mfa_flags": flags}
        prev.update(await self._set_state(user, AccountState.STEP_UP_REQUIRED, (AccountState.ACTIVE.value,)))
        return prev, {"sessions_flagged": len(flags)}

    async def _apply_block_device(self, ctx):
        dev = await self._device(ctx)
        prev = {"device_id": dev.device_id, "blocked": dev.blocked}
        dev.blocked = True
        return prev, {"device_blocked": dev.device_id}

    async def _apply_hold_device_logins(self, ctx):
        dev = await self._device(ctx)
        prev = {"device_id": dev.device_id, "login_hold": dev.login_hold}
        dev.login_hold = True
        return prev, {"logins_held_for_device": dev.device_id}

    async def _apply_lock_account(self, ctx):
        user = await self._user(ctx)
        minutes = int(ctx.params.get("minutes", 30))
        rid = await self._add_restriction(ctx, "login_lock", {}, expires_minutes=minutes)
        prev: dict[str, Any] = {"restriction_ids": [rid]}
        prev.update(await self._set_state(user, AccountState.RESTRICTED, _SOFT_STATES))
        return prev, {"locked_minutes": minutes}

    async def _apply_suspend_account(self, ctx):
        user = await self._user(ctx)
        snaps = await self.sessions.revoke_all(ctx.user_id)
        prev: dict[str, Any] = {"sessions": snaps}
        prev.update(await self._set_state(user, AccountState.SUSPENDED, (
            AccountState.ACTIVE.value, AccountState.STEP_UP_REQUIRED.value, AccountState.RESTRICTED.value)))
        return prev, {"sessions_terminated": len(snaps)}

    async def _apply_notify_analyst(self, ctx):
        return {}, {"notified": True}

    # ------------------------------------------------------------------- revert
    async def revert(self, action_type: ActionType, ctx: EnforcementContext, previous_state: dict[str, Any]) -> dict[str, Any]:
        detail: dict[str, Any] = {}
        ids = previous_state.get("restriction_ids")
        if ids:
            await ctx.session.execute(update(UserRestriction).where(UserRestriction.id.in_(ids)).values(active=False))
            detail["restrictions_lifted"] = len(ids)

        if previous_state.get("state_changed"):
            user = await self._user(ctx)
            if user.account_state == previous_state.get("set_state"):
                user.account_state = previous_state["account_state"]
                detail["account_state"] = user.account_state

        if "role_ids" in previous_state and previous_state["role_ids"]:
            rows = (await ctx.session.execute(select(OrgUserRole).where(OrgUserRole.id.in_(previous_state["role_ids"])))).scalars().all()
            now = utcnow()
            for r in rows:
                if r.expires_at is None or r.expires_at > now:
                    r.revoked = False
            detail["roles_restored"] = len(rows)

        if "sessions" in previous_state:
            detail["sessions_restored"] = await self.sessions.restore(previous_state["sessions"], ctx.user_id)
        if "mfa_flags" in previous_state:
            await self.sessions.restore_mfa(previous_state["mfa_flags"])
            detail["mfa_flags_restored"] = len(previous_state["mfa_flags"])

        if "device_id" in previous_state:
            dev = await ctx.session.get(Device, previous_state["device_id"])
            if dev is not None:
                if "blocked" in previous_state:
                    dev.blocked = previous_state["blocked"]
                if "login_hold" in previous_state:
                    dev.login_hold = previous_state["login_hold"]
                detail["device_restored"] = dev.device_id
        return detail
