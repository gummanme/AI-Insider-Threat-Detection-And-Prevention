"""Risk history (Phase C4): records every change of an employee's rolling risk and serves it for analysts.

Recording is a side note to the existing risk logic (application/iam/risk.py); it never changes a risk value.
Changes happen in two places: alert ingestion (risk rises) and marking an alert a false positive (risk is lowered).
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import select

from backend.app.domain.detection.test_data import is_test_alert
from backend.app.domain.iam.clock import iso
from backend.app.infrastructure.iam.db_models import RiskHistory, SocAlert


async def record(session, *, user_id: str, ts: datetime, before: float | None, after: float, cause: str,
                 alert: SocAlert | None = None, actor: str = "system", source: str = "live") -> RiskHistory:
    row = RiskHistory(
        user_id=user_id, ts=ts, risk_before=None if before is None else round(float(before), 2),
        risk_after=round(float(after), 2), delta=None if before is None else round(float(after) - float(before), 2),
        cause=cause, alert_id=alert.id if alert is not None else None,
        alert_risk=float(alert.risk_score) if alert is not None else None, actor=actor, source=source,
        is_test=bool(alert is not None and is_test_alert(alert.id, alert.model, alert.ext_id)))
    session.add(row)
    await session.flush()
    return row


def history_dict(r: RiskHistory) -> dict[str, Any]:
    return {"id": r.id, "ts": iso(r.ts), "risk_before": r.risk_before, "risk_after": r.risk_after, "delta": r.delta,
            "cause": r.cause, "alert_id": r.alert_id, "alert_risk": r.alert_risk, "actor": r.actor,
            "source": r.source, "is_test": r.is_test}


async def user_history(session, risk_scorer, user_id: str, *, include_test: bool = True, limit: int = 200) -> dict[str, Any]:
    stmt = select(RiskHistory).where(RiskHistory.user_id == user_id)
    if not include_test:
        stmt = stmt.where(RiskHistory.is_test.is_(False))
    rows = (await session.execute(stmt.order_by(RiskHistory.ts.desc(), RiskHistory.id.desc()).limit(limit))).scalars().all()
    rows = list(reversed(rows))
    return {"user": user_id, "current_risk": await risk_scorer.current(user_id),
            "half_life_hours": risk_scorer.half_life_hours, "carry_over": risk_scorer.carry_over,
            "changes": [history_dict(r) for r in rows],
            "test_changes_included": include_test,
            "note": "Risk decays continuously between changes (half-life above); each row is one change."}
