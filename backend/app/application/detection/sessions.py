"""Online session builder (Phase C1): raw activity events -> closed sessions with the deployed model's features.

Reproduces the offline construction in scripts/run_feature_engineering.py, per (user, PC):
  * a logon opens a session; a logoff closes it (the logoff belongs to it); a logon while a session is open closes
    the previous session implicitly and opens a new one;
  * every other event belongs to the open session; events outside any session (before the first logon, between a
    logoff and the next logon) are not used, exactly as offline;
  * features: total_events (incl. logon/logoff), per-type counts, after_hours_events (hour < 7 or >= 19),
    weekend_events (Sat/Sun), session_duration_minutes = (last - first event) in minutes rounded to 2 decimals,
    unique_pcs = 1 (sessions are per PC by construction).
Timestamps are organisation-local wall-clock time, as in CERT (the after-hours rule depends on it).

Only running aggregates are kept per open session (no raw events are stored). Within one delivery, events are
processed in time order with logon first and logoff last among equal timestamps; deliveries must be in time order.
A session that never sees a logoff or another logon stays open until `flush` (offline: the trailing session).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Iterable, Protocol

BUSINESS_HOURS_START = 7
BUSINESS_HOURS_END = 19
COUNT_FIELD = {"logon": "login_count", "logoff": "logout_count", "file_access": "file_access_count",
               "device_connect": "usb_connect_count", "device_disconnect": "usb_disconnect_count",
               "email_sent": "email_sent_count"}
EVENT_TYPES = frozenset(COUNT_FIELD)
_TIE_ORDER = {"logon": 0, "logoff": 2}


def session_key(user: str, pc: str) -> str:
    return f"{user}|{pc}"


def session_id_for(user: str, pc: str, start: datetime) -> str:
    """Deterministic id, so a re-delivered session is recognised as the same one."""
    return "ev-" + hashlib.sha1(f"{user}|{pc}|{start.isoformat()}".encode()).hexdigest()[:24]


@dataclass
class OpenSession:
    user: str
    pc: str
    start: str                                   # ISO timestamp of the opening logon
    first: str
    last: str
    total: int = 0
    after_hours: int = 0
    weekend: int = 0
    counts: dict[str, int] = field(default_factory=lambda: {v: 0 for v in COUNT_FIELD.values()})

    def add(self, ts: datetime, etype: str) -> None:
        iso = ts.isoformat()
        self.first = min(self.first, iso)
        self.last = max(self.last, iso)
        self.total += 1
        self.counts[COUNT_FIELD[etype]] += 1
        if ts.hour < BUSINESS_HOURS_START or ts.hour >= BUSINESS_HOURS_END:
            self.after_hours += 1
        if ts.weekday() >= 5:
            self.weekend += 1

    def features(self) -> dict[str, float]:
        dur = (datetime.fromisoformat(self.last) - datetime.fromisoformat(self.first)).total_seconds() / 60.0
        return {"total_events": self.total, **self.counts, "after_hours_events": self.after_hours,
                "weekend_events": self.weekend, "session_duration_minutes": round(dur, 2), "unique_pcs": 1}

    def closed(self, end: datetime | None) -> dict[str, Any]:
        start = datetime.fromisoformat(self.start)
        return {"session_id": session_id_for(self.user, self.pc, start), "user": self.user, "pc": self.pc,
                "start": self.start, "end": end.isoformat() if end else None, "features": self.features()}


class OpenSessionStore(Protocol):
    async def get(self, key: str) -> OpenSession | None: ...
    async def put(self, key: str, s: OpenSession) -> None: ...
    async def delete(self, key: str) -> None: ...
    async def keys(self) -> list[str]: ...


class RedisOpenSessionStore:
    """Open-session aggregates in Redis (survive API restarts). Keys: detect:open:<user>|<pc>, index detect:open_keys."""
    PREFIX, INDEX = "detect:open:", "detect:open_keys"

    def __init__(self, redis) -> None:
        self.r = redis

    async def get(self, key: str) -> OpenSession | None:
        raw = await self.r.get(self.PREFIX + key)
        return None if raw is None else OpenSession(**json.loads(raw))

    async def put(self, key: str, s: OpenSession) -> None:
        await self.r.set(self.PREFIX + key, json.dumps(asdict(s)))
        await self.r.sadd(self.INDEX, key)

    async def delete(self, key: str) -> None:
        await self.r.delete(self.PREFIX + key)
        await self.r.srem(self.INDEX, key)

    async def keys(self) -> list[str]:
        return sorted(k.decode() if isinstance(k, bytes) else k for k in await self.r.smembers(self.INDEX))


@dataclass
class BuildResult:
    closed: list[dict[str, Any]] = field(default_factory=list)
    received: int = 0
    ignored_type: int = 0
    outside_session: int = 0


def _parse(e: dict[str, Any]) -> tuple[datetime, str, str, str]:
    ts = e["ts"] if isinstance(e["ts"], datetime) else datetime.fromisoformat(str(e["ts"]))
    if ts.tzinfo is not None:
        raise ValueError("timestamps must be organisation-local wall-clock time without a time-zone offset")
    return ts, str(e["type"]), str(e["user"]), str(e["pc"])


class SessionBuilder:
    def __init__(self, store: OpenSessionStore) -> None:
        self.store = store

    async def process(self, events: Iterable[dict[str, Any]]) -> BuildResult:
        res = BuildResult()
        parsed = []
        for e in events:
            res.received += 1
            ts, etype, user, pc = _parse(e)
            if etype not in EVENT_TYPES:
                res.ignored_type += 1
                continue
            parsed.append((ts, _TIE_ORDER.get(etype, 1), etype, user, pc))
        parsed.sort(key=lambda x: (x[0], x[1]))
        cache: dict[str, OpenSession | None] = {}
        for ts, _, etype, user, pc in parsed:
            key = session_key(user, pc)
            if key not in cache:
                cache[key] = await self.store.get(key)
            cur = cache[key]
            if etype == "logon":
                if cur is not None:
                    res.closed.append(cur.closed(ts))           # implicit close at the next logon
                iso = ts.isoformat()
                cur = OpenSession(user=user, pc=pc, start=iso, first=iso, last=iso)
                cur.add(ts, etype)
            elif cur is None:
                res.outside_session += 1                         # no open session: not used (as offline)
                continue
            elif etype == "logoff":
                cur.add(ts, etype)
                res.closed.append(cur.closed(ts))
                cur = None
            else:
                cur.add(ts, etype)
            cache[key] = cur
        for key, cur in cache.items():
            if cur is None:
                await self.store.delete(key)
            else:
                await self.store.put(key, cur)
        return res

    async def flush(self) -> list[dict[str, Any]]:
        """Close every open session without an end (end of stream)."""
        out = []
        for key in await self.store.keys():
            cur = await self.store.get(key)
            if cur is not None:
                out.append(cur.closed(None))
            await self.store.delete(key)
        return out

    async def open_count(self) -> int:
        return len(await self.store.keys())
