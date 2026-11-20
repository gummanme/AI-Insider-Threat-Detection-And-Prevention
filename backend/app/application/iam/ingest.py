"""Alert ingestion: model output -> stored alert -> risk update -> policy -> enforcement -> dashboard."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

import structlog
from sqlalchemy import func, select

from backend.app.application.iam.enforcement import EnforcementService
from backend.app.application import risk_history
from backend.app.application.incidents import IncidentService
from backend.app.application.iam.serializers import action_dict, alert_dict
from backend.app.domain.iam.clock import to_naive_utc, utcnow
from backend.app.domain.iam.entities import IngestAlert, NotFound
from backend.app.infrastructure.iam.container import IamContainer
from backend.app.infrastructure.iam import geo
from backend.app.infrastructure.iam.db_models import OrgUser, SocAlert, UserBaseline

logger = structlog.get_logger("app.iam.ingest")


class IngestService:
    def __init__(self, container: IamContainer, enforcement: EnforcementService) -> None:
        self.c = container
        self.enforcement = enforcement
        self.incidents = IncidentService(container)

    async def ingest(self, session, payload: IngestAlert) -> dict[str, Any]:
        if payload.alert_id:
            dup = (await session.execute(select(SocAlert).where(SocAlert.ext_id == payload.alert_id))).scalar_one_or_none()
            if dup is not None:
                return {"duplicate": True, "alert": alert_dict(dup), "actions": []}

        user = await session.get(OrgUser, payload.user)
        if user is None:
            raise NotFound(f"Unknown user {payload.user}")

        ts = to_naive_utc(payload.timestamp) or utcnow()
        risk_before = await self.c.risk.current(user.user_id, ts)       # for the risk history (C4)
        risk_after = await self.c.risk.add(user.user_id, payload.risk_score, ts)
        user.risk_score = risk_after

        # The CERT models carry no network data; fill location/IP from the user's (simulated) home office.
        location, source_ip = payload.location, payload.source_ip
        if not location or not source_ip:
            base = await session.get(UserBaseline, user.user_id)
            if base is not None and base.home_city in geo.OFFICES:
                location = location or base.home_city
                source_ip = source_ip or geo.office_ip(geo.OFFICES[base.home_city], user.user_id)

        alert = SocAlert(
            ext_id=payload.alert_id, user_id=user.user_id, threat_type=payload.threat_type,
            severity=payload.severity.value, risk_score=payload.risk_score, ts=ts, source_ip=source_ip,
            device=payload.device, location=location, indicators=payload.indicators, model=payload.model,
            confidence=payload.confidence, features=payload.features, user_risk_after=risk_after,
        )
        session.add(alert)
        await session.flush()
        await risk_history.record(session, user_id=user.user_id, ts=ts, before=risk_before, after=risk_after,
                                  cause="alert", alert=alert)

        engine = self.c.policy_engine
        _, playbook = engine.playbook_for(payload.threat_type)
        repeat = 1
        if playbook is not None and playbook.escalate is not None:
            since = ts - timedelta(minutes=playbook.escalate.window_minutes)
            repeat = int((await session.execute(select(func.count()).select_from(SocAlert).where(
                SocAlert.user_id == user.user_id, SocAlert.threat_type == alert.threat_type,
                SocAlert.ts >= since, SocAlert.ts <= ts))).scalar_one())

        planned = engine.evaluate(threat_type=payload.threat_type, severity=payload.severity.value,
                                  risk=risk_after, repeat_count=repeat)
        tier = engine.tier_for(risk_after).name

        await self.c.audit.append(
            session, event_type="alert.ingested", subject=user.user_id, alert_id=alert.id, rule=f"tier:{tier}",
            detail={"threat_type": alert.threat_type, "severity": alert.severity, "alert_risk": alert.risk_score,
                    "user_risk": risk_after, "planned": [p.type.value for p in planned], "repeat_count": repeat,
                    "model": alert.model, "event_time": ts})
        await self.c.emit("alert.new", alert_dict(alert))

        # Phase C3: group the alert into the employee's incident (test-generated alerts are never grouped).
        incident = await self.incidents.attach_alert(session, alert)

        actions = await self.enforcement.dispatch_planned(session, planned, user, alert)
        logger.info("alert ingested", alert_id=alert.id, user=user.user_id, risk=risk_after, tier=tier,
                    actions=[a.action_type for a in actions])
        return {"duplicate": False, "alert": alert_dict(alert), "tier": tier, "user_risk": risk_after,
                "incident_id": incident.id if incident is not None else None,
                "actions": [action_dict(a) for a in actions]}
