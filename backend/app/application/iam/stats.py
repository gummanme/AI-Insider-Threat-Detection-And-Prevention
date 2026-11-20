"""KPI numbers for the dashboard cards."""
from __future__ import annotations

from typing import Any

from sqlalchemy import func, select

from backend.app.domain.iam.enums import AccountState, ActionStatus, ApprovalStatus
from backend.app.infrastructure.iam.db_models import AccessEvent, EnforcementAction, Incident, OrgUser, SocAlert


async def _count(session, stmt) -> int:
    return int((await session.execute(stmt)).scalar_one())


async def compute_stats(session) -> dict[str, Any]:
    open_alerts = await _count(session, select(func.count()).select_from(SocAlert).where(SocAlert.status == "open"))
    critical = await _count(session, select(func.count()).select_from(SocAlert).where(
        SocAlert.status == "open", SocAlert.severity == "critical"))
    logins_pending = await _count(session, select(func.count()).select_from(AccessEvent).where(
        AccessEvent.status == ApprovalStatus.PENDING.value))
    executed = await _count(session, select(func.count()).select_from(EnforcementAction).where(
        EnforcementAction.status == ActionStatus.EXECUTED.value))
    auto = await _count(session, select(func.count()).select_from(EnforcementAction).where(
        EnforcementAction.status == ActionStatus.EXECUTED.value, EnforcementAction.automatic.is_(True)))
    pending_actions = await _count(session, select(func.count()).select_from(EnforcementAction).where(
        EnforcementAction.status == ActionStatus.PENDING.value))
    undone = await _count(session, select(func.count()).select_from(EnforcementAction).where(
        EnforcementAction.status == ActionStatus.UNDONE.value))
    suspended = await _count(session, select(func.count()).select_from(OrgUser).where(
        OrgUser.account_state == AccountState.SUSPENDED.value))
    restricted = await _count(session, select(func.count()).select_from(OrgUser).where(
        OrgUser.account_state.in_([AccountState.RESTRICTED.value, AccountState.STEP_UP_REQUIRED.value])))
    fp = await _count(session, select(func.count()).select_from(SocAlert).where(SocAlert.status == "dismissed"))
    active_incidents = await _count(session, select(func.count()).select_from(Incident).where(
        Incident.status.in_(["open", "acknowledged", "investigating"])))
    unassigned_incidents = await _count(session, select(func.count()).select_from(Incident).where(
        Incident.status.in_(["open", "acknowledged", "investigating"]), Incident.assignee.is_(None)))
    return {
        "open_alerts": open_alerts,
        "critical_alerts": critical,
        "logins_awaiting_approval": logins_pending,
        "actions_taken": executed,
        "actions_automatic": auto,
        "actions_manual": executed - auto,
        "actions_pending_confirmation": pending_actions,
        "actions_undone": undone,
        "accounts_suspended": suspended,
        "accounts_restricted": restricted,
        "false_positives": fp,
        "active_incidents": active_incidents,
        "unassigned_incidents": unassigned_incidents,
    }
