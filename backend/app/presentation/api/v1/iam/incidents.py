"""Incident API (Phase C3). Mounted at /api/v1/soc/incidents; every route needs a SOC login.

GET  /                        list (status=active|open|acknowledged|investigating|resolved|closed, user, assignee)
GET  /counts                  number of incidents per status
GET  /{id}                    incident with its alerts and timeline
POST /{id}/acknowledge        take it (assigns to you if unassigned)
POST /{id}/investigate
POST /{id}/assign             {"assignee": "<operator>" | null}
POST /{id}/notes              {"text": "..."}
POST /{id}/resolve            {"resolution": true_positive|false_positive|benign|duplicate|inconclusive, "note": "..."}
POST /{id}/close              SOC lead
POST /{id}/reopen             {"note": "..."}; reopening a closed incident needs a SOC lead
Incidents never change user risk, alert status or enforcement actions.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from backend.app.application.incidents import IncidentService, incident_dict
from backend.app.domain.iam.entities import Operator
from backend.app.infrastructure.iam.runtime import IamRuntime
from backend.app.presentation.api.v1.iam.deps import analyst, get_runtime

router = APIRouter(prefix="/soc/incidents", tags=["SOC incidents"])


class AssignBody(BaseModel):
    assignee: str | None = None


class TextBody(BaseModel):
    text: str = Field(..., min_length=1, max_length=4000)


class ResolveBody(BaseModel):
    resolution: str
    note: str = Field("", max_length=4000)


class NoteBody(BaseModel):
    note: str = Field("", max_length=4000)


def _svc(rt: IamRuntime) -> IncidentService:
    return IncidentService(rt.container)


@router.get("")
async def list_incidents(status: str = "", user: str = "", assignee: str = "", limit: int = Query(100, ge=1, le=500),
                         offset: int = 0, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        return await _svc(rt).list_incidents(s, status=status, user=user, assignee=assignee, limit=limit, offset=offset)


@router.get("/counts")
async def incident_counts(op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        return await _svc(rt).counts(s)


@router.get("/{incident_id}")
async def get_incident(incident_id: int, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        return await _svc(rt).detail(s, incident_id)


async def _do(rt: IamRuntime, fn, *args):
    async with rt.container.write() as s:
        inc = await fn(s, *args)
        return incident_dict(inc)


@router.post("/{incident_id}/acknowledge")
async def acknowledge(incident_id: int, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    return await _do(rt, _svc(rt).acknowledge, op, incident_id)


@router.post("/{incident_id}/investigate")
async def investigate(incident_id: int, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    return await _do(rt, _svc(rt).investigate, op, incident_id)


@router.post("/{incident_id}/assign")
async def assign(incident_id: int, body: AssignBody, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    return await _do(rt, _svc(rt).assign, op, incident_id, body.assignee)


@router.post("/{incident_id}/notes")
async def add_note(incident_id: int, body: TextBody, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    return await _do(rt, _svc(rt).note, op, incident_id, body.text)


@router.post("/{incident_id}/resolve")
async def resolve(incident_id: int, body: ResolveBody, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    return await _do(rt, _svc(rt).resolve, op, incident_id, body.resolution, body.note)


@router.post("/{incident_id}/close")
async def close(incident_id: int, body: NoteBody | None = None, op: Operator = Depends(analyst),
                rt: IamRuntime = Depends(get_runtime)):
    return await _do(rt, _svc(rt).close, op, incident_id, body.note if body else "")


@router.post("/{incident_id}/reopen")
async def reopen(incident_id: int, body: NoteBody | None = None, op: Operator = Depends(analyst),
                 rt: IamRuntime = Depends(get_runtime)):
    return await _do(rt, _svc(rt).reopen, op, incident_id, body.note if body else "")
