"""Detection model API (Phase B, shadow mode). Mounted at /api/v1/detection.

POST /shadow/score    the scoring pipeline posts finished sessions (service key, or a SOC lead token)
GET  /model           the loaded model, its manifest evidence and the mode            (SOC analyst)
GET  /shadow/summary  counts of what the model WOULD have done                         (SOC analyst)
GET  /shadow/scores   individual shadow scores, filterable                             (SOC analyst)
POST /events          raw activity events -> online sessions -> shadow score on close (service key or lead)
POST /sessions/flush  close and score every still-open session (end of stream)       (service key or lead)
GET  /sessions/open   number of open sessions held by the builder                     (SOC analyst)

Nothing here creates SOC alerts, changes user risk or triggers enforcement.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select

from backend.app.domain.iam.clock import iso
from backend.app.domain.iam.entities import Operator
from backend.app.infrastructure.iam.db_models import ShadowScore
from backend.app.infrastructure.iam.runtime import IamRuntime
from backend.app.presentation.api.v1.iam.deps import analyst, get_runtime, service_or_operator

router = APIRouter(prefix="/detection", tags=["Detection (shadow)"])


class SessionIn(BaseModel):
    session_id: str = Field(..., min_length=1, max_length=64)
    user: str = Field(..., min_length=1, max_length=16)
    pc: str = Field("", max_length=32)
    start: datetime | None = None
    end: datetime | None = None
    features: dict[str, float]


class ScoreBatch(BaseModel):
    source: str = Field("api", description="cert_replay | api | test; only cert_replay counts as validation evidence")
    sessions: list[SessionIn]
    include_results: bool = False


class EventIn(BaseModel):
    user: str = Field(..., min_length=1, max_length=16)
    pc: str = Field(..., min_length=1, max_length=32)
    ts: datetime
    type: str = Field(..., max_length=32, description="logon | logoff | file_access | device_connect | "
                                                       "device_disconnect | email_sent; other types are ignored")


class EventBatch(BaseModel):
    source: str = Field("events", description="events | event_replay")
    events: list[EventIn]


class FlushBody(BaseModel):
    source: str = "events"


def _shadow(rt: IamRuntime):
    if rt.shadow is None:
        raise HTTPException(503, "Shadow detection is not loaded (DETECTION_MODE=off or model artefact unavailable)")
    return rt.shadow


@router.post("/shadow/score")
async def shadow_score(body: ScoreBatch, caller: str = Depends(service_or_operator), rt: IamRuntime = Depends(get_runtime)):
    svc = _shadow(rt)
    limit = rt.container.settings.DETECTION_MAX_BATCH
    if len(body.sessions) > limit:
        raise HTTPException(413, f"At most {limit} sessions per request")
    items = [s.model_dump() for s in body.sessions]
    try:
        async with rt.container.write() as s:
            out = await svc.score_and_record(s, items, body.source)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if not body.include_results:
        out.pop("results", None)
    out["caller"] = caller
    return out


@router.get("/model")
async def model_info(op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)) -> dict[str, Any]:
    if rt.shadow is None:
        return {"mode": rt.container.settings.DETECTION_MODE, "loaded": False}
    m = rt.shadow.runtime.manifest
    return {"mode": "shadow", "loaded": True, "version": m["version"], "algorithm": m["algorithm"],
            "features": m["features"], "training": m["training"], "calibration": m["calibration"],
            "reproduces": m["reproduces"], "runtime_artifact": m["runtime_artifact"],
            "reference_metrics_test_period": m["reference_metrics_test_period"], "built_at": m["built_at"]}


@router.get("/shadow/summary")
async def shadow_summary(source: str = Query("", description="one source (default: the most recently scored); 'all' adds sources and may double-count"),
                         op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    svc = _shadow(rt)
    async with rt.container.read() as s:
        return await svc.summary(s, source or None)


@router.get("/shadow/scores")
async def shadow_scores(user: str = "", would_alert: bool | None = None, min_risk: float = 0.0,
                        limit: int = Query(100, ge=1, le=1000), op: Operator = Depends(analyst),
                        rt: IamRuntime = Depends(get_runtime)):
    svc = _shadow(rt)
    stmt = select(ShadowScore).where(ShadowScore.model_version == svc.version, ShadowScore.risk >= min_risk)
    if user:
        stmt = stmt.where(ShadowScore.user_id == user)
    if would_alert is not None:
        stmt = stmt.where(ShadowScore.would_alert.is_(would_alert))
    stmt = stmt.order_by(ShadowScore.risk.desc(), ShadowScore.id).limit(limit)
    async with rt.container.read() as s:
        rows = (await s.execute(stmt)).scalars().all()
    return [{"session_id": r.session_id, "user": r.user_id, "device": r.device_id, "start": iso(r.session_start),
             "end": iso(r.session_end), "score": r.score, "risk": r.risk, "would_alert": r.would_alert,
             "would_tier": r.would_tier, "would_threat_type": r.would_threat_type, "would_actions": r.would_actions,
             "source": r.source, "model_version": r.model_version} for r in rows]


async def _score_closed(rt: IamRuntime, s, closed: list[dict], source: str) -> dict:
    if not closed:
        return {"scored": 0, "stored": 0, "would_alert": 0}
    out = await rt.shadow.score_and_record(s, closed, source)
    return {"scored": out["received"], "stored": out["stored"], "would_alert": out["would_alert"]}


@router.post("/events")
async def ingest_events(body: EventBatch, caller: str = Depends(service_or_operator), rt: IamRuntime = Depends(get_runtime)):
    """Workflow A, shadow: raw activity -> session builder -> features -> deployed model -> shadow_scores."""
    svc = _shadow(rt)
    if svc.sessions is None:
        raise HTTPException(503, "Session builder not available")
    if body.source not in ("events", "event_replay"):
        raise HTTPException(422, "source must be 'events' or 'event_replay'")
    limit = rt.container.settings.DETECTION_MAX_BATCH * 4
    if len(body.events) > limit:
        raise HTTPException(413, f"At most {limit} events per request")
    try:
        async with rt.container.write() as s:
            built = await svc.sessions.process([e.model_dump() for e in body.events])
            scored = await _score_closed(rt, s, built.closed, body.source)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"mode": "shadow", "model_version": svc.version, "received": built.received,
            "ignored_type": built.ignored_type, "outside_session": built.outside_session,
            "sessions_closed": len(built.closed), **scored, "caller": caller}


@router.post("/sessions/flush")
async def flush_sessions(body: FlushBody | None = None, caller: str = Depends(service_or_operator),
                         rt: IamRuntime = Depends(get_runtime)):
    svc = _shadow(rt)
    source = (body.source if body else "events")
    if source not in ("events", "event_replay"):
        raise HTTPException(422, "source must be 'events' or 'event_replay'")
    async with rt.container.write() as s:
        closed = await svc.sessions.flush()
        scored = await _score_closed(rt, s, closed, source)
    return {"mode": "shadow", "sessions_closed": len(closed), **scored, "caller": caller}


@router.get("/sessions/open")
async def open_sessions(op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    svc = _shadow(rt)
    return {"open_sessions": await svc.sessions.open_count() if svc.sessions else 0}
