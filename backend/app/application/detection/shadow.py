"""Shadow-mode detection: score sessions with the deployed model and record what the system WOULD do.

Deliberately isolated from prevention. This service is given only the model runtime and the (pure) policy engine; it
has no reference to the risk scorer, the alert ingestion or the enforcement service, so it cannot raise an alert,
change a user's risk or execute an action. Its only side effect is rows in `shadow_scores`.

`would_actions` is the policy's plan for a single alert of that risk with no accumulated user risk (the real path
combines risk over time); it shows the policy's reaction to the model, not a replay of user histories.
"""
from __future__ import annotations

import time
from datetime import datetime
from typing import Any, Sequence

import structlog
from sqlalchemy import case, func, select

from backend.app.application.iam.policy_engine import PolicyEngine
from backend.app.domain.iam.clock import to_naive_utc, utcnow
from backend.app.infrastructure.iam.alert_adapter import MIN_ALERT_RISK, classify_threat
from backend.app.infrastructure.iam.db_models import DetectionModelVersion, ShadowScore
from backend.app.infrastructure.ml.isolation_forest_runtime import IsolationForestRuntime

logger = structlog.get_logger("app.detection.shadow")

# cert_replay: processed CERT sessions (Phase B); events / event_replay: sessions built online from raw activity
# events (Phase C; event_replay = recorded CERT events delivered as a stream); api / test: anything else.
ALLOWED_SOURCES = frozenset({"cert_replay", "events", "event_replay", "api", "test"})


def severity_for_risk(risk: float) -> str:
    return "high" if risk >= 70 else ("medium" if risk >= MIN_ALERT_RISK else "low")


class ShadowScoringService:
    mode = "shadow"

    def __init__(self, runtime: IsolationForestRuntime, policy_engine: PolicyEngine, sessions=None) -> None:
        self.runtime = runtime
        self.policy_engine = policy_engine
        self.sessions = sessions          # SessionBuilder for raw events (Phase C1), or None

    @property
    def version(self) -> str:
        return self.runtime.version

    async def register(self, session) -> None:
        """Record the loaded model version (idempotent)."""
        m = self.runtime.manifest
        row = await session.get(DetectionModelVersion, m["version"])
        sha = m["runtime_artifact"]["sha256"]
        if row is None:
            session.add(DetectionModelVersion(version=m["version"], algorithm=m["algorithm"], artifact_sha256=sha,
                                              features=list(m["features"]), manifest=m, mode=self.mode))
        elif row.artifact_sha256 != sha:
            raise RuntimeError(f"model version {m['version']} is already registered with a different artefact; "
                               "build a new version instead of overwriting one")

    def evaluate(self, items: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
        """Pure scoring: no I/O. Each item: session_id, user, pc, start, end, features{...}."""
        X = self.runtime.vectorize([it["features"] for it in items])
        scores = self.runtime.score(X)
        risks = self.runtime.risk(scores)
        out = []
        for it, s, r in zip(items, scores, risks):
            r = float(r)
            alert = r >= MIN_ALERT_RISK
            threat = classify_threat(it["features"], {"if": alert}) if alert else ""
            planned = self.policy_engine.evaluate(threat_type=threat, severity=severity_for_risk(r), risk=r) if alert else []
            out.append({
                "session_id": str(it["session_id"]), "user": it["user"], "pc": it.get("pc") or "",
                "start": it.get("start"), "end": it.get("end"), "score": float(s), "risk": r, "would_alert": alert,
                "would_tier": self.policy_engine.tier_for(r).name, "would_threat_type": threat,
                "would_actions": [{"type": p.type.value, "params": p.params, "rule": p.rule, "confirm": p.confirm}
                                  for p in planned],
            })
        return out

    async def score_and_record(self, session, items: Sequence[dict[str, Any]], source: str) -> dict[str, Any]:
        if source not in ALLOWED_SOURCES:
            raise ValueError(f"source must be one of {sorted(ALLOWED_SOURCES)}")
        t0 = time.perf_counter()
        results = self.evaluate(items)
        score_ms = (time.perf_counter() - t0) * 1000
        ids = [r["session_id"] for r in results]
        existing = set((await session.execute(select(ShadowScore.session_id).where(
            ShadowScore.model_version == self.version, ShadowScore.session_id.in_(ids)))).scalars().all())
        stored = 0
        now = utcnow()
        for r in results:
            if r["session_id"] in existing:
                continue
            existing.add(r["session_id"])
            session.add(ShadowScore(
                session_id=r["session_id"], model_version=self.version, user_id=r["user"], device_id=r["pc"],
                session_start=_ts(r["start"]), session_end=_ts(r["end"]), score=r["score"], risk=r["risk"],
                would_alert=r["would_alert"], would_tier=r["would_tier"], would_threat_type=r["would_threat_type"],
                would_actions=r["would_actions"], source=source, scored_at=now))
            stored += 1
        await session.flush()
        logger.info("shadow batch scored", version=self.version, n=len(results), stored=stored,
                    would_alert=sum(r["would_alert"] for r in results), score_ms=round(score_ms, 1))
        return {"mode": self.mode, "model_version": self.version, "received": len(results), "stored": stored,
                "duplicates": len(results) - stored, "would_alert": sum(r["would_alert"] for r in results),
                "score_ms": round(score_ms, 2), "results": results}

    async def summary(self, session, source: str | None = None) -> dict[str, Any]:
        """Counts for ONE source by default (Phase D1): the replays score the same sessions once per source, so adding
        sources double-counts. No source given -> the source scored most recently; 'all' -> every source, labelled."""
        per_source = dict((await session.execute(select(ShadowScore.source, func.count()).where(
            ShadowScore.model_version == self.version).group_by(ShadowScore.source))).all())
        if not source:
            latest = (await session.execute(select(ShadowScore.source).where(ShadowScore.model_version == self.version)
                                            .order_by(ShadowScore.scored_at.desc(), ShadowScore.id.desc()).limit(1))).scalar_one_or_none()
            source = latest or "all"
        cond = [ShadowScore.model_version == self.version]
        if source != "all":
            cond.append(ShadowScore.source == source)
        total = (await session.execute(select(func.count()).select_from(ShadowScore).where(*cond))).scalar_one()
        by_tier = dict((await session.execute(select(ShadowScore.would_tier, func.count()).where(*cond)
                                              .group_by(ShadowScore.would_tier))).all())
        alerts = (await session.execute(select(func.count()).select_from(ShadowScore).where(
            *cond, ShadowScore.would_alert.is_(True)))).scalar_one()
        by_threat = dict((await session.execute(select(ShadowScore.would_threat_type, func.count()).where(
            *cond, ShadowScore.would_alert.is_(True)).group_by(ShadowScore.would_threat_type))).all())
        top = (await session.execute(select(
            ShadowScore.user_id, func.max(ShadowScore.risk), func.count(),
            func.sum(case((ShadowScore.would_alert.is_(True), 1), else_=0))).where(*cond)
            .group_by(ShadowScore.user_id).order_by(func.max(ShadowScore.risk).desc()).limit(20))).all()
        return {"mode": self.mode, "model_version": self.version, "source": source, "sessions": total,
                "available_sources": {k: int(v) for k, v in per_source.items()},
                "double_counting_possible": source == "all" and len(per_source) > 1,
                "would_alert": alerts, "would_alert_rate": (alerts / total) if total else 0.0, "by_tier": by_tier,
                "by_threat_type": by_threat,
                "top_users_by_max_risk": [{"user": u, "max_risk": float(mx), "sessions": int(n), "would_alert": int(a or 0)}
                                          for u, mx, n, a in top],
                "note": "Shadow mode: these are not alerts. No risk, alert or enforcement change results from them."}


def _ts(v) -> datetime | None:
    if v is None or v == "":
        return None
    if isinstance(v, datetime):
        return to_naive_utc(v)
    return to_naive_utc(datetime.fromisoformat(str(v).replace("Z", "+00:00")))
