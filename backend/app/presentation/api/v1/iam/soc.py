"""SOC dashboard API. Mounted at /api/v1/soc. Every route needs a SOC login."""
from __future__ import annotations

import asyncio
import hashlib
from typing import Any

import structlog
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from sqlalchemy import select

from backend.app.application.iam.iam_auth import Unauthorized
from backend.app.application.iam.serializers import action_dict, alert_dict, event_dict
from backend.app.application.iam.stats import compute_stats
from backend.app.application.incidents import incident_ids_for
from backend.app.application.test_data_filter import genuine_action_clause, genuine_alert_clause
from backend.app.domain.iam.clock import iso, utcnow
from backend.app.domain.iam.entities import IngestAlert, NotFound, Operator
from backend.app.domain.iam.enums import ActionType, ApprovalStatus
from backend.app.infrastructure.iam.db_models import (
    AccessEvent, ActionApproval, AuditLogEntry, EnforcementAction, FalsePositiveFeedback, SocAlert,
)
from backend.app.infrastructure.iam.runtime import IamRuntime
from backend.app.presentation.api.v1.iam.deps import (
    admin, analyst, get_runtime, lead, service_or_operator,
)

logger = structlog.get_logger("app.iam.soc")
router = APIRouter(prefix="/soc", tags=["SOC"])


class LoginBody(BaseModel):
    username: str
    password: str


class RefreshBody(BaseModel):
    refresh_token: str


class DemoLoginBody(BaseModel):
    role: str = "soc_lead"


class ActionBody(BaseModel):
    alert_id: int | None = None
    user_id: str | None = None
    device_id: str | None = None
    note: str = ""


class FalsePositiveBody(BaseModel):
    alert_id: int
    note: str = ""
    undo_actions: bool = True


class NoteBody(BaseModel):
    note: str = ""


class PolicyBody(BaseModel):
    yaml: str = Field(..., min_length=10)


# ------------------------------------------------------------------------ auth
@router.post("/auth/login")
async def soc_login(body: LoginBody, rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.write() as s:
        return await rt.soc_auth.login(s, body.username, body.password)


@router.get("/auth/config")
async def soc_auth_config(rt: IamRuntime = Depends(get_runtime)):
    """Public: tells the console whether one-click demo sign-in is enabled."""
    return {"demo_login": bool(rt.container.settings.SOC_DEMO_AUTOLOGIN),
            "roles": ["soc_analyst", "soc_lead", "admin"] if rt.container.settings.SOC_DEMO_AUTOLOGIN else []}


@router.post("/auth/demo-login")
async def soc_demo_login(body: DemoLoginBody, rt: IamRuntime = Depends(get_runtime)):
    """Sign in as a seeded demo operator without a password. 404 unless SOC_DEMO_AUTOLOGIN=true."""
    if not rt.container.settings.SOC_DEMO_AUTOLOGIN:
        raise HTTPException(404)
    async with rt.container.write() as s:
        return await rt.soc_auth.demo_login(s, body.role)


@router.post("/auth/refresh")
async def soc_refresh(body: RefreshBody, rt: IamRuntime = Depends(get_runtime)):
    """Rotating refresh (D3.1): returns a new access + refresh pair; the presented refresh token stops working.
    Re-using an old refresh token revokes the whole session."""
    async with rt.container.write() as s:
        return await rt.soc_auth.refresh(s, body.refresh_token)


@router.post("/auth/logout")
async def soc_logout(authorization: str | None = Header(None), rt: IamRuntime = Depends(get_runtime)):
    """Server-side logout (D3.1): ends the session; its access and refresh tokens stop working immediately."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})
    async with rt.container.write() as s:
        await rt.soc_auth.logout(s, authorization[7:].strip())
    return {"ok": True}


@router.get("/auth/me")
async def soc_me(op: Operator = Depends(analyst)):
    return {"username": op.username, "role": op.role.value, "org_user_id": op.org_user_id}


# ---------------------------------------------------------------------- ingestion
@router.post("/ingest/alert")
async def ingest_alert(payload: IngestAlert, caller: str = Depends(service_or_operator),
                       rt: IamRuntime = Depends(get_runtime)):
    """Receives detection-model output; stores it, runs the policy engine, pushes to the dashboard."""
    async with rt.container.write() as s:
        return await rt.ingest.ingest(s, payload)


# ------------------------------------------------------------------------ alerts
@router.get("/alerts")
async def list_alerts(status: str = "", severity: str = "", q: str = "", user: str = "",
                      limit: int = Query(100, le=500), offset: int = 0,
                      include_test: bool = Query(False, description="also list test-generated alerts (flagged is_test)"),
                      op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        stmt = select(SocAlert).order_by(SocAlert.ts.desc(), SocAlert.id.desc()).limit(limit).offset(offset)
        if not include_test:
            stmt = stmt.where(genuine_alert_clause())
        if status:
            stmt = stmt.where(SocAlert.status == status)
        if severity:
            stmt = stmt.where(SocAlert.severity == severity)
        if user:
            stmt = stmt.where(SocAlert.user_id == user)
        if q:
            stmt = stmt.where(SocAlert.user_id.ilike(f"%{q}%") | SocAlert.threat_type.ilike(f"%{q}%"))
        rows = (await s.execute(stmt)).scalars().all()
        links = await incident_ids_for(s, [a.id for a in rows])
        return [{**alert_dict(a), "incident_id": links.get(a.id)} for a in rows]


@router.get("/alerts/{alert_id}")
async def get_alert(alert_id: int, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        a = await s.get(SocAlert, alert_id)
        if a is None:
            raise NotFound(f"Unknown alert {alert_id}")
        acts = (await s.execute(select(EnforcementAction).where(EnforcementAction.alert_id == alert_id)
                                .order_by(EnforcementAction.id))).scalars().all()
        links = await incident_ids_for(s, [a.id])
        return {**alert_dict(a, list(acts)), "incident_id": links.get(a.id)}


@router.get("/alerts/{alert_id}/explanation")
async def explain_alert(alert_id: int, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    """Explainability for one SOC alert: the per-model scores the alert carries, plus (when the alert came from a
    scored session) that session's SHAP features, graph relationships and grounded explanation from the detection
    pipeline's own outputs. Read-only; nothing is recomputed or invented."""
    async with rt.container.read() as s:
        a = await s.get(SocAlert, alert_id)
        if a is None:
            raise NotFound(f"Unknown alert {alert_id}")
        feats = a.features if isinstance(a.features, dict) else {}
        ext = a.ext_id or ""
    session_id = feats.get("source_session_id") or ext
    out: dict[str, Any] = {"alert_id": alert_id, "session_id": None, "available": False,
                           "model_scores": feats.get("scores") or {}, "model_flags": feats.get("flags") or {},
                           "session": feats.get("session") or {}, "shap": [], "graph": {}, "behaviour": {},
                           "explanation": "", "reason": ""}
    if not session_id:
        out["reason"] = "This alert was not produced from a model-scored session."
        return out
    from backend.app.presentation.api.dependencies import get_alert_repository
    repo = await asyncio.to_thread(get_alert_repository)          # cached singleton; first call loads the data
    ctx = await repo.get_alert_context(session_id)
    if ctx is None:
        out["reason"] = ("This alert came from a rule-based scenario (for example a login or access rule), "
                         "not from a model-scored session, so there are no SHAP values for it.")
        return out
    expl = await repo.get_alert_explanation(session_id)
    out.update({
        "session_id": session_id, "available": True,
        "model_scores": out["model_scores"] or ctx.model_scores.model_dump(),
        "shap": [f.model_dump() for f in ctx.shap_evidence.top_features],
        "graph": ctx.graph_evidence.relationships.model_dump()
        if ctx.graph_evidence and ctx.graph_evidence.relationships else {},
        "behaviour": ctx.behavioral_evidence.model_dump() if ctx.behavioral_evidence else {},
        "explanation": expl.grounded_explanation if expl else "",
        "risk_level": expl.risk_level if expl else None,
        "final_risk_score": expl.final_risk_score if expl else None,
    })
    return out


# ----------------------------------------------------------------------- actions
async def _resolve_target(rt: IamRuntime, s, body: ActionBody) -> str:
    if body.user_id:
        return body.user_id
    if body.alert_id:
        a = await s.get(SocAlert, body.alert_id)
        if a is None:
            raise NotFound(f"Unknown alert {body.alert_id}")
        return a.user_id
    raise HTTPException(422, "Provide user_id or alert_id")


async def _run_action(rt: IamRuntime, op: Operator, ptype: ActionType, body: ActionBody,
                      params: dict[str, Any] | None = None) -> dict[str, Any]:
    async with rt.container.write() as s:
        user_id = await _resolve_target(rt, s, body)
        p = dict(params or {})
        if body.device_id:
            p["device_id"] = body.device_id
        action = await rt.enforcement.request(s, op, ptype, user_id, alert_id=body.alert_id, params=p, note=body.note)
        staged = action.status == "pending"
        return {"action": action_dict(action), "staged": staged,
                "message": ("Staged for sign-off: " + f"needs {action.required_role}"
                            + (f" ({action.requires_approvals} approvals)" if action.requires_approvals > 1 else ""))
                if staged else "Action executed"}


@router.post("/actions/terminate-session")
async def terminate_session(body: ActionBody, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    return await _run_action(rt, op, ActionType.TERMINATE_SESSIONS, body)


@router.post("/actions/suspend-account")
async def suspend_account(body: ActionBody, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    return await _run_action(rt, op, ActionType.SUSPEND_ACCOUNT, body)


@router.post("/actions/force-mfa")
async def force_mfa(body: ActionBody, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    return await _run_action(rt, op, ActionType.FORCE_MFA, body)


@router.post("/actions/block-device")
async def block_device(body: ActionBody, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    return await _run_action(rt, op, ActionType.BLOCK_DEVICE, body)


@router.post("/actions/mark-false-positive")
async def mark_false_positive(body: FalsePositiveBody, op: Operator = Depends(analyst),
                              rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.write() as s:
        return await rt.enforcement.mark_false_positive(s, op, body.alert_id, body.note, body.undo_actions)


@router.post("/actions/{action_id}/undo")
async def undo_action(action_id: int, body: NoteBody | None = None, op: Operator = Depends(analyst),
                      rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.write() as s:
        a = await rt.enforcement.undo(s, op, action_id, body.note if body else "")
        return {"action": action_dict(a)}


@router.post("/actions/{action_id}/approve")
async def approve_action(action_id: int, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    """Confirm a staged action (e.g. a suspension). Needs the role the action asks for."""
    async with rt.container.write() as s:
        a = await rt.enforcement.approve(s, op, action_id)
        return {"action": action_dict(a), "executed": a.status == "executed"}


@router.post("/actions/{action_id}/reject")
async def reject_action(action_id: int, body: NoteBody | None = None, op: Operator = Depends(analyst),
                        rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.write() as s:
        a = await rt.enforcement.reject(s, op, action_id, body.note if body else "")
        return {"action": action_dict(a)}


@router.get("/actions/log")
async def action_log(limit: int = Query(100, le=500), offset: int = 0, user: str = "", include_test: bool = False,
                     op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        stmt = select(EnforcementAction, SocAlert).join(SocAlert, SocAlert.id == EnforcementAction.alert_id, isouter=True) \
            .order_by(EnforcementAction.id.desc()).limit(limit).offset(offset)
        if not include_test:
            stmt = stmt.where(genuine_action_clause())
        if user:
            stmt = stmt.where(EnforcementAction.user_id == user)
        return [action_dict(a, al) for a, al in (await s.execute(stmt)).all()]


@router.get("/actions/pending")
async def pending_actions(include_test: bool = False, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    """Staged actions with their countdown (`expires_at`)."""
    async with rt.container.read() as s:
        stmt = select(EnforcementAction, SocAlert).join(SocAlert, SocAlert.id == EnforcementAction.alert_id, isouter=True) \
            .where(EnforcementAction.status == "pending").order_by(EnforcementAction.expires_at)
        if not include_test:
            stmt = stmt.where(genuine_action_clause())
        out = []
        for a, al in (await s.execute(stmt)).all():
            d = action_dict(a, al)
            d["approvers"] = list((await s.execute(select(ActionApproval.approver).where(
                ActionApproval.action_id == a.id, ActionApproval.decision == "approve"))).scalars().all())
            out.append(d)
        return out


# ------------------------------------------------------------------ logins / activity
@router.get("/logins/pending")
async def pending_logins(op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        rows = (await s.execute(select(AccessEvent).where(AccessEvent.status == ApprovalStatus.PENDING.value)
                                .order_by(AccessEvent.expires_at))).scalars().all()
        return [event_dict(e) for e in rows]


@router.post("/logins/{event_id}/approve")
async def approve_login(event_id: int, body: NoteBody | None = None, op: Operator = Depends(analyst),
                        rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.write() as s:
        return event_dict(await rt.approvals.resolve(s, op, event_id, True, body.note if body else ""))


@router.post("/logins/{event_id}/deny")
async def deny_login(event_id: int, body: NoteBody | None = None, op: Operator = Depends(analyst),
                     rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.write() as s:
        return event_dict(await rt.approvals.resolve(s, op, event_id, False, body.note if body else ""))


@router.get("/activity")
async def activity(filter: str = "", q: str = "", limit: int = Query(100, le=500),
                   op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        stmt = select(AccessEvent).order_by(AccessEvent.id.desc()).limit(limit)
        if filter == "pending":
            stmt = stmt.where(AccessEvent.status == ApprovalStatus.PENDING.value)
        elif filter == "flagged":
            stmt = stmt.where(AccessEvent.flagged.is_(True))
        if q:
            stmt = stmt.where(AccessEvent.user_id.ilike(f"%{q}%") | AccessEvent.ip.ilike(f"%{q}%")
                              | AccessEvent.activity.ilike(f"%{q}%"))
        return [event_dict(e) for e in (await s.execute(stmt)).scalars().all()]


# ------------------------------------------------------------------ stats / audit / policy
@router.get("/stats")
async def stats(include_test: bool = False, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    """KPIs. Test-generated alerts and their actions are excluded unless include_test=true (Phase D1)."""
    async with rt.container.read() as s:
        return await compute_stats(s, include_test=include_test)


@router.get("/overview")
async def overview(include_test: bool = False, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    """One consistent snapshot for the SOC overview (Phase D1): alerts, incidents, response, access, detection, audit.
    Every number is computed on the server with the same test-data rule; the shadow figures name their source."""
    from sqlalchemy import func  # noqa: PLC0415

    from backend.app.application.incidents import IncidentService  # noqa: PLC0415
    async with rt.container.read() as s:
        st = await compute_stats(s, include_test=include_test)
        sev = dict((await s.execute(select(SocAlert.severity, func.count()).where(
            SocAlert.status == "open", *([] if include_test else [genuine_alert_clause()]))
            .group_by(SocAlert.severity))).all())
        incidents = await IncidentService(rt.container).counts(s)
        audit_last = (await s.execute(select(func.max(AuditLogEntry.seq)))).scalar_one()
        detection = {"mode": rt.container.settings.DETECTION_MODE, "loaded": rt.shadow is not None}
        if rt.shadow is not None:
            summ = await rt.shadow.summary(s, None)
            detection.update({"model_version": rt.shadow.version, "shadow_source": summ["source"],
                              "shadow_sessions": summ["sessions"], "shadow_would_alert": summ["would_alert"],
                              "shadow_would_alert_rate": summ["would_alert_rate"],
                              "available_sources": summ["available_sources"]})
    return {
        "generated_at": iso(utcnow()),
        "test_data": st["test_data"],
        "alerts": {"open": st["open_alerts"], "critical_open": st["critical_alerts"], "open_by_severity": sev,
                   "false_positives": st["false_positives"]},
        "incidents": {**incidents, "unassigned_active": st["unassigned_incidents"]},
        "response": {"pending_confirmation": st["actions_pending_confirmation"], "executed": st["actions_taken"],
                     "automatic": st["actions_automatic"], "manual": st["actions_manual"], "undone": st["actions_undone"]},
        "access": {"logins_awaiting_approval": st["logins_awaiting_approval"],
                   "accounts_suspended": st["accounts_suspended"], "accounts_restricted": st["accounts_restricted"]},
        "detection": detection,
        "audit": {"last_seq": audit_last},
    }


@router.get("/audit")
async def audit_log(limit: int = Query(100, le=1000), before_seq: int | None = None, event_type: str = "",
                    subject: str = "", op: Operator = Depends(lead), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        stmt = select(AuditLogEntry).order_by(AuditLogEntry.seq.desc()).limit(limit)
        if before_seq:
            stmt = stmt.where(AuditLogEntry.seq < before_seq)
        if event_type:
            stmt = stmt.where(AuditLogEntry.event_type == event_type)
        if subject:
            stmt = stmt.where(AuditLogEntry.subject == subject)
        return [{"seq": r.seq, "time": iso(r.ts), "actor": r.actor, "actor_type": r.actor_type, "event": r.event_type,
                 "subject": r.subject, "automatic": r.automatic, "alert_id": r.alert_id, "rule": r.rule,
                 "detail": r.detail, "hash": r.hash, "prev_hash": r.prev_hash}
                for r in (await s.execute(stmt)).scalars().all()]


@router.get("/audit/verify")
async def audit_verify(op: Operator = Depends(lead), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        report = await rt.container.audit.verify_chain(s)
        return {"ok": report.ok, "entries_checked": report.checked, "first_bad_seq": report.first_bad_seq,
                "problem": report.problem, "sequence_gaps": report.sequence_gaps or [],
                "first_seq": report.first_seq, "last_seq": report.last_seq, "head_hash": report.head_hash}


@router.get("/policy")
async def get_policy(op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    p = rt.container.policies.response
    return {"yaml": rt.container.policies.response_yaml(),
            "summary": {"tiers": [{"name": t.name, "min": t.min_risk, "max": t.max_risk,
                                   "actions": [a.type.value for a in t.actions]} for t in p.tiers],
                        "playbooks": list(p.playbooks)}}


@router.put("/policy")
async def put_policy(body: PolicyBody, op: Operator = Depends(admin), rt: IamRuntime = Depends(get_runtime)):
    """Admin: replace the response policy. Invalid YAML is rejected and the old policy stays active."""
    store = rt.container.policies
    old = hashlib.sha256(store.response_yaml().encode()).hexdigest()
    try:
        store.replace_response(body.yaml)
    except Exception as exc:
        raise HTTPException(422, f"Invalid policy: {exc}") from exc
    rt.container.apply_policies()
    async with rt.container.write() as s:
        await rt.container.audit.append(
            s, event_type="policy.updated", actor=op.username, actor_type="analyst", automatic=False,
            detail={"old_sha256": old, "new_sha256": hashlib.sha256(body.yaml.encode()).hexdigest()})
    return {"ok": True}


@router.get("/feedback")
async def feedback(limit: int = Query(200, le=2000), op: Operator = Depends(lead), rt: IamRuntime = Depends(get_runtime)):
    """Labelled false-positive examples for retraining."""
    async with rt.container.read() as s:
        rows = (await s.execute(select(FalsePositiveFeedback).order_by(FalsePositiveFeedback.id.desc()).limit(limit))).scalars().all()
        return [{"id": r.id, "alert_id": r.alert_id, "user": r.user_id, "threat_type": r.threat_type, "label": r.label,
                 "analyst": r.analyst, "note": r.note, "created_at": iso(r.created_at), "features": r.features} for r in rows]


# -------------------------------------------------------------------------- live feed
def _ws_origin_allowed(websocket: WebSocket, settings) -> bool:
    """Browser Origin must be one of ALLOWED_ORIGINS, SOC_WS_EXTRA_ORIGINS or the API's own origin."""
    origin = websocket.headers.get("origin")
    if not origin:
        return False
    allowed = set(settings.ALLOWED_ORIGINS or [])
    allowed |= {o.strip() for o in (settings.SOC_WS_EXTRA_ORIGINS or "").split(",") if o.strip()}
    host = websocket.headers.get("host")
    if host:
        allowed |= {f"http://{host}", f"https://{host}"}
    return origin in allowed


@router.post("/ws-ticket")
async def ws_ticket(request: Request, authorization: str | None = Header(None), op: Operator = Depends(analyst),
                    rt: IamRuntime = Depends(get_runtime)):
    """D3.2: a single-use ticket (30 s) for opening the live feed. Bound to this session and the page's Origin.
    The ticket is sent in the first WebSocket message, never in a URL."""
    async with rt.container.read() as s:
        return await rt.soc_auth.issue_ws_ticket(s, authorization[7:].strip(), request.headers.get("origin"))


@router.websocket("/ws")
async def soc_ws(websocket: WebSocket):
    """Pushes alert.new / alert.updated / action.* / login.* / incident.* events as they happen.

    D3.2 authentication: (1) the Origin must be allowed; (2) no credential may appear in the URL (the old
    `?token=` method is refused); (3) within SOC_WS_AUTH_TIMEOUT_SECONDS the client sends
    {"type": "auth", "ticket": "..."}; the ticket is consumed (single use), must not be expired, must come from the
    same origin it was issued to, and its session must still be valid; (4) the session is re-checked every
    SOC_WS_RECHECK_SECONDS and the socket closes (4401) when it ends."""
    rt: IamRuntime | None = getattr(websocket.app.state, "iam", None)
    if rt is None:
        await websocket.close(code=1013)
        return
    settings = rt.container.settings
    if any(k in websocket.query_params for k in ("token", "ticket", "access_token")):
        await websocket.close(code=4401)          # credentials in URLs end up in logs: refused outright
        return
    if not _ws_origin_allowed(websocket, settings):
        await websocket.close(code=4403)
        return
    await websocket.accept()
    try:
        first = await asyncio.wait_for(websocket.receive_json(), timeout=settings.SOC_WS_AUTH_TIMEOUT_SECONDS)
    except Exception:
        await websocket.close(code=4401)
        return
    ticket = first.get("ticket") if isinstance(first, dict) and first.get("type") == "auth" else None
    data = await rt.container.ws_tickets.consume(ticket) if isinstance(ticket, str) and ticket else None
    if data is None or (data.get("origin") and data["origin"] != websocket.headers.get("origin")):
        await websocket.close(code=4401)
        return
    try:
        async with rt.container.read() as s:
            op = await rt.soc_auth.check_session(s, data["sid"], data["username"])
            stats = await compute_stats(s)
    except Unauthorized:
        await websocket.close(code=4401)
        return
    await websocket.send_json({"type": "hello", "data": {"operator": op.username, "role": op.role.value,
                                                         "stats": stats}})

    async def pump() -> None:
        async for event in rt.container.bus.subscribe():
            if event:
                await websocket.send_json(event)

    async def recheck() -> None:
        while True:
            await asyncio.sleep(settings.SOC_WS_RECHECK_SECONDS)
            try:
                async with rt.container.read() as s:
                    await rt.soc_auth.check_session(s, data["sid"], data["username"])
            except Unauthorized:
                await websocket.close(code=4401)
                return

    tasks = [asyncio.create_task(pump()), asyncio.create_task(recheck())]
    try:
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"type": "pong", "data": {}})
    except WebSocketDisconnect:
        pass
    except Exception as exc:  # pragma: no cover - network noise
        logger.info("ws closed", error=str(exc))
    finally:
        for t in tasks:
            t.cancel()
