"""Incident service (Phase C3): groups SOC alerts into incidents and runs the incident lifecycle.

* attach_alert: called by alert ingestion. Test-generated alerts (backend/app/domain/detection/test_data.py) are never
  grouped, so historical test data cannot shape incidents. The alert joins the employee's ACTIVE incident when it is
  within INCIDENT_GROUP_WINDOW_HOURS of that incident's alert span; otherwise it opens a new incident.
* lifecycle: acknowledge, assign, investigate, note, resolve (with a resolution), close (SOC lead), reopen.
  Every change is recorded on the incident timeline AND in the hash-chained audit log, and pushed to the console.
* No side effects on prevention: incidents never change user risk, alert status or enforcement actions.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Any

import structlog
from sqlalchemy import func, select

from backend.app.domain.detection.test_data import is_test_alert
from backend.app.domain.iam.clock import iso, utcnow
from backend.app.domain.iam.entities import Conflict, Forbidden, NotFound, Operator
from backend.app.domain.iam.enums import SocRole
from backend.app.domain.incidents import (
    ACTIVE, RESOLUTION_EFFECTS, IncidentStatus, Resolution, can_transition, max_severity, title_for,
)
from backend.app.infrastructure.iam.db_models import (
    FalsePositiveFeedback, Incident, IncidentAlert, IncidentEvent, SocAlert, SocOperator,
)

logger = structlog.get_logger("app.incidents")


def incident_dict(i: Incident) -> dict[str, Any]:
    return {"id": i.id, "user": i.user_id, "status": i.status, "severity": i.severity, "max_risk": i.max_risk,
            "title": i.title, "threat_types": list(i.threat_types or []), "alert_count": i.alert_count,
            "first_alert_at": iso(i.first_alert_at), "last_alert_at": iso(i.last_alert_at), "assignee": i.assignee,
            "resolution": i.resolution, "resolution_note": i.resolution_note,
            "related_incident_id": i.related_incident_id, "created_at": iso(i.created_at),
            "updated_at": iso(i.updated_at), "resolved_at": iso(i.resolved_at), "resolved_by": i.resolved_by,
            "closed_at": iso(i.closed_at), "closed_by": i.closed_by}


async def incident_ids_for(session, alert_ids: list[int]) -> dict[int, int]:
    """alert id -> incident id, for the alert API (Phase D2). Alerts outside any incident are absent."""
    if not alert_ids:
        return {}
    rows = (await session.execute(select(IncidentAlert.alert_id, IncidentAlert.incident_id).where(
        IncidentAlert.alert_id.in_(list(alert_ids))))).all()
    return {int(a): int(i) for a, i in rows}


def event_row_dict(e: IncidentEvent) -> dict[str, Any]:
    return {"id": e.id, "ts": iso(e.ts), "actor": e.actor, "kind": e.kind, "detail": e.detail or {}}


class IncidentService:
    def __init__(self, container) -> None:
        self.c = container

    @property
    def window(self) -> timedelta:
        return timedelta(hours=float(getattr(self.c.settings, "INCIDENT_GROUP_WINDOW_HOURS", 24.0)))

    # ------------------------------------------------------------------ helpers
    async def _event(self, session, inc: Incident, kind: str, actor: str, actor_type: str, detail: dict,
                     audit_detail: dict | None = None, alert_id: int | None = None) -> None:
        session.add(IncidentEvent(incident_id=inc.id, actor=actor, kind=kind, detail=detail))
        inc.updated_at = utcnow()
        await self.c.audit.append(
            session, event_type=f"incident.{kind}", actor=actor, actor_type=actor_type, subject=inc.user_id,
            automatic=actor_type == "system", alert_id=alert_id, rule=f"incident:{inc.id}",
            detail={"incident_id": inc.id, **(audit_detail if audit_detail is not None else detail)})
        await self.c.emit("incident.updated", incident_dict(inc))

    async def _load(self, session, incident_id: int) -> Incident:
        inc = await session.get(Incident, incident_id)
        if inc is None:
            raise NotFound(f"Unknown incident {incident_id}")
        return inc

    @staticmethod
    def _no_self(op: Operator, inc: Incident) -> None:
        if op.org_user_id and op.org_user_id == inc.user_id:
            raise Forbidden("Analysts cannot work incidents about their own account")

    async def _transition(self, session, inc: Incident, target: IncidentStatus, op: Operator, extra: dict) -> None:
        if not can_transition(inc.status, target.value):
            raise Conflict(f"Incident is {inc.status}; cannot move to {target.value}")
        before = inc.status
        inc.status = target.value
        await self._event(session, inc, "status", op.username, "analyst", {"from": before, "to": target.value, **extra})

    # ------------------------------------------------------------------ grouping
    async def attach_alert(self, session, alert: SocAlert) -> Incident | None:
        """Group a stored alert into an incident (idempotent). Returns None for test-generated alerts."""
        if is_test_alert(alert.id, alert.model, alert.ext_id):
            return None
        existing = (await session.execute(select(IncidentAlert).where(IncidentAlert.alert_id == alert.id))).scalar_one_or_none()
        if existing is not None:
            return await session.get(Incident, existing.incident_id)
        w = self.window
        inc = (await session.execute(select(Incident).where(
            Incident.user_id == alert.user_id, Incident.status.in_([s.value for s in ACTIVE]),
            Incident.last_alert_at >= alert.ts - w, Incident.first_alert_at <= alert.ts + w)
            .order_by(Incident.last_alert_at.desc()).limit(1))).scalar_one_or_none()
        if inc is None:
            prev = (await session.execute(select(Incident.id).where(Incident.user_id == alert.user_id)
                                          .order_by(Incident.last_alert_at.desc()).limit(1))).scalar_one_or_none()
            inc = Incident(user_id=alert.user_id, status=IncidentStatus.OPEN.value, severity=alert.severity,
                           max_risk=float(alert.risk_score or 0), title=title_for([alert.threat_type]),
                           threat_types=[alert.threat_type], alert_count=0, first_alert_at=alert.ts,
                           last_alert_at=alert.ts, related_incident_id=prev, resolution_note="")
            session.add(inc)
            await session.flush()
            await self._event(session, inc, "created", "system", "system",
                              {"first_alert_id": alert.id, "related_incident_id": prev}, alert_id=alert.id)
        types = list(dict.fromkeys([*(inc.threat_types or []), alert.threat_type]))
        inc.threat_types = types
        inc.title = title_for(types)
        inc.severity = max_severity(inc.severity, alert.severity)
        inc.max_risk = max(float(inc.max_risk or 0), float(alert.risk_score or 0))
        inc.first_alert_at = min(inc.first_alert_at, alert.ts)
        inc.last_alert_at = max(inc.last_alert_at, alert.ts)
        inc.alert_count = int(inc.alert_count or 0) + 1
        session.add(IncidentAlert(incident_id=inc.id, alert_id=alert.id))
        await session.flush()
        await self._event(session, inc, "alert_added", "system", "system",
                          {"alert_id": alert.id, "threat_type": alert.threat_type, "severity": alert.severity,
                           "risk": alert.risk_score}, alert_id=alert.id)
        return inc

    # ------------------------------------------------------------------ lifecycle
    async def acknowledge(self, session, op: Operator, incident_id: int) -> Incident:
        inc = await self._load(session, incident_id)
        self._no_self(op, inc)
        if inc.assignee is None:
            inc.assignee = op.username
        await self._transition(session, inc, IncidentStatus.ACKNOWLEDGED, op, {"assignee": inc.assignee})
        return inc

    async def investigate(self, session, op: Operator, incident_id: int) -> Incident:
        inc = await self._load(session, incident_id)
        self._no_self(op, inc)
        await self._transition(session, inc, IncidentStatus.INVESTIGATING, op, {})
        return inc

    async def assign(self, session, op: Operator, incident_id: int, assignee: str | None) -> Incident:
        inc = await self._load(session, incident_id)
        self._no_self(op, inc)
        if inc.status == IncidentStatus.CLOSED.value:
            raise Conflict("Incident is closed")
        if assignee:
            target = await session.get(SocOperator, assignee)
            if target is None or not target.is_active:
                raise NotFound(f"Unknown or inactive SOC operator {assignee}")
            if target.org_user_id and target.org_user_id == inc.user_id:
                raise Forbidden("An incident cannot be assigned to the operator it is about")
        before = inc.assignee
        inc.assignee = assignee or None
        await self._event(session, inc, "assigned", op.username, "analyst", {"from": before, "to": inc.assignee})
        return inc

    async def note(self, session, op: Operator, incident_id: int, text: str) -> Incident:
        inc = await self._load(session, incident_id)
        self._no_self(op, inc)
        text = (text or "").strip()
        if not text:
            raise Conflict("Empty note")
        await self._event(session, inc, "note", op.username, "analyst", {"text": text[:4000]},
                          audit_detail={"length": len(text)})
        return inc

    async def resolve(self, session, op: Operator, incident_id: int, resolution: str, note: str = "") -> Incident:
        inc = await self._load(session, incident_id)
        self._no_self(op, inc)
        try:
            res = Resolution(resolution)
        except ValueError as exc:
            raise Conflict(f"Unknown resolution '{resolution}'") from exc
        if not can_transition(inc.status, IncidentStatus.RESOLVED.value):
            raise Conflict(f"Incident is {inc.status}; cannot move to resolved")
        inc.resolution, inc.resolution_note = res.value, (note or "")[:4000]
        inc.resolved_at, inc.resolved_by = utcnow(), op.username
        effects = await self._apply_resolution(session, inc, res, op)
        await self._transition(session, inc, IncidentStatus.RESOLVED, op,
                               {"resolution": res.value, "note": inc.resolution_note, **effects})
        return inc

    async def _apply_resolution(self, session, inc: Incident, res: Resolution, op: Operator) -> dict[str, Any]:
        """Phase D2: propagate the resolution to the incident's OPEN alerts and record model feedback.
        Never changes risk or enforcement. Returns what was changed (stored on the timeline and in the audit log)."""
        from backend.app.application.iam.serializers import alert_dict  # noqa: PLC0415
        new_status, label = RESOLUTION_EFFECTS[res]
        alert_ids = (await session.execute(select(IncidentAlert.alert_id).where(
            IncidentAlert.incident_id == inc.id))).scalars().all()
        alerts = (await session.execute(select(SocAlert).where(SocAlert.id.in_(alert_ids))
                                         .order_by(SocAlert.id))).scalars().all() if alert_ids else []
        changed, feedback, skipped = [], [], []
        for a in alerts:
            if new_status and a.status == "open":
                changed.append({"alert_id": a.id, "from": a.status, "to": new_status})
                a.status = new_status
                await self.c.emit("alert.updated", alert_dict(a))
            elif new_status:
                skipped.append({"alert_id": a.id, "status": a.status})
            if label:
                dup = (await session.execute(select(FalsePositiveFeedback.id).where(
                    FalsePositiveFeedback.alert_id == a.id, FalsePositiveFeedback.label == label))).first()
                if dup is not None:
                    continue
                row = FalsePositiveFeedback(
                    alert_id=a.id, user_id=a.user_id, threat_type=a.threat_type, label=label, analyst=op.username,
                    note=f"incident #{inc.id} resolved as {res.value}",
                    features={"alert": {"threat_type": a.threat_type, "severity": a.severity, "risk_score": a.risk_score,
                                        "timestamp": a.ts.isoformat(), "model": a.model, "indicators": a.indicators},
                              "model_features": a.features, "incident_id": inc.id, "source": "incident_resolution"})
                session.add(row)
                await session.flush()
                feedback.append(row.id)
        return {"alerts_changed": changed, "alerts_left_unchanged": skipped, "feedback_ids": feedback,
                "feedback_label": label, "risk_changed": False, "enforcement_changed": False}

    async def close(self, session, op: Operator, incident_id: int, note: str = "") -> Incident:
        if op.rank < SocRole.LEAD.rank:
            raise Forbidden("Closing an incident requires soc_lead")
        inc = await self._load(session, incident_id)
        self._no_self(op, inc)
        inc.closed_at, inc.closed_by = utcnow(), op.username
        await self._transition(session, inc, IncidentStatus.CLOSED, op, {"note": (note or "")[:4000]})
        return inc

    async def reopen(self, session, op: Operator, incident_id: int, note: str = "") -> Incident:
        inc = await self._load(session, incident_id)
        self._no_self(op, inc)
        if inc.status == IncidentStatus.CLOSED.value and op.rank < SocRole.LEAD.rank:
            raise Forbidden("Reopening a closed incident requires soc_lead")
        if not can_transition(inc.status, IncidentStatus.INVESTIGATING.value):
            raise Conflict(f"Incident is {inc.status}; cannot reopen")
        prev = {"resolution": inc.resolution, "closed_by": inc.closed_by}
        restored = await self._undo_resolution_alert_changes(session, inc)
        await self._transition(session, inc, IncidentStatus.INVESTIGATING, op,
                               {"note": (note or "")[:4000], "previous": prev, "alerts_restored": restored,
                                "feedback_retained": True})
        inc.resolution, inc.resolved_at, inc.resolved_by, inc.closed_at, inc.closed_by = None, None, None, None, None
        return inc

    async def _undo_resolution_alert_changes(self, session, inc: Incident) -> list[dict[str, Any]]:
        """Reopen puts back the alert statuses the last resolution changed (if nobody changed them since).
        Feedback rows are kept as history."""
        from backend.app.application.iam.serializers import alert_dict  # noqa: PLC0415
        events = (await session.execute(select(IncidentEvent).where(
            IncidentEvent.incident_id == inc.id, IncidentEvent.kind == "status")
            .order_by(IncidentEvent.id.desc()))).scalars().all()
        last = next((e for e in events if (e.detail or {}).get("to") == IncidentStatus.RESOLVED.value), None)
        restored = []
        for ch in ((last.detail or {}).get("alerts_changed") or []) if last else []:
            a = await session.get(SocAlert, ch["alert_id"])
            if a is not None and a.status == ch["to"]:
                a.status = ch["from"]
                restored.append({"alert_id": a.id, "from": ch["to"], "to": ch["from"]})
                await self.c.emit("alert.updated", alert_dict(a))
        return restored

    # ------------------------------------------------------------------ queries
    async def list_incidents(self, session, *, status: str = "", user: str = "", assignee: str = "", limit: int = 100,
                   offset: int = 0) -> list[dict[str, Any]]:
        stmt = select(Incident)
        if status == "active":
            stmt = stmt.where(Incident.status.in_([s.value for s in ACTIVE]))
        elif status:
            stmt = stmt.where(Incident.status == status)
        if user:
            stmt = stmt.where(Incident.user_id == user)
        if assignee:
            stmt = stmt.where(Incident.assignee == assignee)
        stmt = stmt.order_by(Incident.last_alert_at.desc(), Incident.id.desc()).limit(limit).offset(offset)
        return [incident_dict(i) for i in (await session.execute(stmt)).scalars().all()]

    async def detail(self, session, incident_id: int) -> dict[str, Any]:
        from backend.app.application.iam.serializers import alert_dict  # noqa: PLC0415
        inc = await self._load(session, incident_id)
        alert_ids = (await session.execute(select(IncidentAlert.alert_id).where(
            IncidentAlert.incident_id == inc.id))).scalars().all()
        alerts = (await session.execute(select(SocAlert).where(SocAlert.id.in_(alert_ids))
                                         .order_by(SocAlert.ts, SocAlert.id))).scalars().all() if alert_ids else []
        events = (await session.execute(select(IncidentEvent).where(IncidentEvent.incident_id == inc.id)
                                         .order_by(IncidentEvent.id))).scalars().all()
        return {**incident_dict(inc), "alerts": [{**alert_dict(a), "incident_id": inc.id} for a in alerts],
                "timeline": [event_row_dict(e) for e in events]}

    async def counts(self, session) -> dict[str, int]:
        rows = (await session.execute(select(Incident.status, func.count()).group_by(Incident.status))).all()
        out = {s.value: 0 for s in IncidentStatus}
        out.update({k: int(v) for k, v in rows})
        out["active"] = sum(out[s.value] for s in ACTIVE)
        return out
