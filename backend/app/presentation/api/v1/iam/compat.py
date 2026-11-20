"""Routes shaped exactly like the contract in soc_dashboard.html, so the original console
works against this backend by changing only API_BASE. Mounted at /api (not /api/v1).

  GET  /api/alerts                  -> [{id,time,user,threat,severity,score,status,...}]
  GET  /api/activity                -> [{id,time,user,activity,ip,location,device,flagged,reason,decision}]
  POST /api/alerts/{id}/action      -> {action: terminate_session|suspend_account|require_mfa|block_device|dismiss}
  POST /api/activity/{id}/decision  -> {decision: approved|denied}

The analyst identity comes from the bearer token; any `analyst` field in the body is ignored.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select

from backend.app.application.iam.serializers import action_dict, alert_dict, event_dict
from backend.app.domain.iam.entities import NotFound, Operator
from backend.app.domain.iam.enums import ActionType
from backend.app.infrastructure.iam.db_models import AccessEvent, SocAlert
from backend.app.infrastructure.iam.runtime import IamRuntime
from backend.app.presentation.api.v1.iam.deps import analyst, get_runtime

router = APIRouter(prefix="/api", tags=["Dashboard compat"])

_ACTIONS = {
    "terminate_session": ActionType.TERMINATE_SESSIONS,
    "suspend_account": ActionType.SUSPEND_ACCOUNT,
    "require_mfa": ActionType.FORCE_MFA,
    "block_device": ActionType.BLOCK_DEVICE,
}


class AlertActionBody(BaseModel):
    action: str
    alert_id: int | None = None
    user: str | None = None
    analyst: str | None = None   # ignored: identity is taken from the token


class DecisionBody(BaseModel):
    decision: str
    event_id: int | None = None
    user: str | None = None
    analyst: str | None = None


@router.get("/alerts")
async def alerts(include_test: bool = False, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    from backend.app.application.test_data_filter import genuine_alert_clause  # noqa: PLC0415
    async with rt.container.read() as s:
        stmt = select(SocAlert).order_by(SocAlert.ts.desc(), SocAlert.id.desc()).limit(300)
        if not include_test:
            stmt = stmt.where(genuine_alert_clause())
        rows = (await s.execute(stmt)).scalars().all()
        from backend.app.application.incidents import incident_ids_for  # noqa: PLC0415
        links = await incident_ids_for(s, [a.id for a in rows])
        return [{**alert_dict(a), "incident_id": links.get(a.id)} for a in rows]


@router.get("/activity")
async def activity(op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        rows = (await s.execute(select(AccessEvent).order_by(AccessEvent.id.desc()).limit(200))).scalars().all()
        return [event_dict(e) for e in rows]


@router.post("/alerts/{alert_id}/action")
async def alert_action(alert_id: int, body: AlertActionBody, op: Operator = Depends(analyst),
                       rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.write() as s:
        alert = await s.get(SocAlert, alert_id)
        if alert is None:
            raise NotFound(f"Unknown alert {alert_id}")
        if body.action == "dismiss":
            res = await rt.enforcement.mark_false_positive(s, op, alert_id)
            return {"ok": True, "staged": False, **res}
        ptype = _ACTIONS.get(body.action)
        if ptype is None:
            raise HTTPException(422, f"Unknown action '{body.action}'")
        action = await rt.enforcement.request(s, op, ptype, alert.user_id, alert_id=alert_id)
        return {"ok": True, "staged": action.status == "pending", "action": action_dict(action)}


@router.post("/activity/{event_id}/decision")
async def activity_decision(event_id: int, body: DecisionBody, op: Operator = Depends(analyst),
                            rt: IamRuntime = Depends(get_runtime)):
    if body.decision not in ("approved", "denied"):
        raise HTTPException(422, "decision must be 'approved' or 'denied'")
    async with rt.container.write() as s:
        ev = await rt.approvals.resolve(s, op, event_id, body.decision == "approved")
        return {"ok": True, **event_dict(ev)}
