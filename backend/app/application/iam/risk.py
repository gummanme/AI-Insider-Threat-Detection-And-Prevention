"""Rolling, decaying per-user risk score (0-100)."""
from __future__ import annotations

import math
from datetime import datetime, timezone

from backend.app.domain.iam.clock import utcnow


def decay(score: float, elapsed_seconds: float, half_life_hours: float) -> float:
    """Exponential decay. A negative elapsed time (clock skew / replay) means no decay."""
    if score <= 0 or half_life_hours <= 0:
        return max(score, 0.0)
    elapsed = max(elapsed_seconds, 0.0)
    return score * math.pow(0.5, elapsed / (half_life_hours * 3600.0))


def combine(current: float, incoming: float, carry_over: float) -> float:
    """New rolling score: the larger of the two plus a share of the smaller.

    Several moderate alerts therefore add up, but a single low alert cannot dilute a
    high score.
    """
    hi, lo = max(current, incoming), min(current, incoming)
    return min(100.0, hi + carry_over * lo)


def _epoch(ts: datetime | None) -> float:
    ts = ts or utcnow()
    return ts.replace(tzinfo=timezone.utc).timestamp()


class RiskScorer:
    """Reads/writes the rolling score in a `RiskStore` (Redis in production)."""

    def __init__(self, store, half_life_hours: float, carry_over: float) -> None:
        self.store = store
        self.half_life_hours = half_life_hours
        self.carry_over = carry_over

    def configure(self, half_life_hours: float, carry_over: float) -> None:
        self.half_life_hours = half_life_hours
        self.carry_over = carry_over

    async def current(self, user_id: str, now: datetime | None = None) -> float:
        stored = await self.store.get(user_id)
        if stored is None:
            return 0.0
        score, ts = stored
        return round(decay(score, _epoch(now) - ts, self.half_life_hours), 2)

    async def add(self, user_id: str, alert_score: float, event_time: datetime | None = None) -> float:
        now = _epoch(event_time)
        stored = await self.store.get(user_id)
        base = 0.0
        if stored is not None:
            score, ts = stored
            base = decay(score, now - ts, self.half_life_hours)
            now = max(now, ts)  # never move the anchor backwards
        new = round(combine(base, max(0.0, min(100.0, alert_score)), self.carry_over), 2)
        await self.store.set(user_id, new, now)
        return new

    async def forgive(self, user_id: str, amount: float, now: datetime | None = None) -> float:
        """Lower the score (used when an analyst marks an alert as a false positive)."""
        new = round(max(0.0, await self.current(user_id, now) - amount), 2)
        await self.store.set(user_id, new, _epoch(now))
        return new

    async def reset(self, user_id: str) -> None:
        await self.store.delete(user_id)
