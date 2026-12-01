"""Redis-backed state: sessions, risk, last-login, pending-approval queue, rate limiter, pub/sub."""
from __future__ import annotations

import json
import time
from typing import Any, AsyncIterator

import structlog

logger = structlog.get_logger("app.iam.redis")

EVENT_CHANNEL = "soc.events"


def _s(v: Any) -> str:
    return v.decode() if isinstance(v, bytes) else str(v)


class SessionStore:
    """Server-side sessions. Deleting the key revokes the user's tokens instantly."""

    def __init__(self, redis) -> None:
        self.r = redis

    @staticmethod
    def _key(sid: str) -> str:
        return f"sess:{sid}"

    @staticmethod
    def _ukey(uid: str) -> str:
        return f"user_sessions:{uid}"

    async def create(self, sid: str, user_id: str, *, mfa: bool, device: str, ip: str,
                     ttl_seconds: int, refresh_jti: str) -> None:
        now = int(time.time())
        await self.r.hset(self._key(sid), mapping={
            "user_id": user_id, "mfa": "1" if mfa else "0", "device": device, "ip": ip,
            "created": now, "refresh_jti": refresh_jti,
        })
        await self.r.expire(self._key(sid), ttl_seconds)
        await self.r.sadd(self._ukey(user_id), sid)

    async def get(self, sid: str) -> dict[str, str] | None:
        data = await self.r.hgetall(self._key(sid))
        if not data:
            return None
        return {_s(k): _s(v) for k, v in data.items()}

    async def set_field(self, sid: str, field: str, value: str) -> None:
        if await self.r.exists(self._key(sid)):
            await self.r.hset(self._key(sid), field, value)

    async def list_for_user(self, user_id: str) -> list[str]:
        """Live session ids (stale set members are pruned)."""
        live: list[str] = []
        for raw in await self.r.smembers(self._ukey(user_id)):
            sid = _s(raw)
            if await self.r.exists(self._key(sid)):
                live.append(sid)
            else:
                await self.r.srem(self._ukey(user_id), sid)
        return live

    async def snapshot(self, user_id: str) -> list[dict[str, Any]]:
        out = []
        for sid in await self.list_for_user(user_id):
            data = await self.get(sid)
            if data is not None:
                ttl = await self.r.ttl(self._key(sid))
                out.append({"sid": sid, "data": data, "ttl": max(int(ttl), 1)})
        return out

    async def revoke(self, sid: str) -> None:
        data = await self.get(sid)
        await self.r.delete(self._key(sid))
        if data:
            await self.r.srem(self._ukey(data["user_id"]), sid)

    async def revoke_all(self, user_id: str) -> list[dict[str, Any]]:
        """Revoke every session; returns the snapshots so the action can be undone."""
        snaps = await self.snapshot(user_id)
        for snap in snaps:
            await self.r.delete(self._key(snap["sid"]))
        await self.r.delete(self._ukey(user_id))
        return snaps

    async def restore(self, snaps: list[dict[str, Any]], user_id: str) -> int:
        n = 0
        for snap in snaps:
            await self.r.hset(self._key(snap["sid"]), mapping=snap["data"])
            await self.r.expire(self._key(snap["sid"]), snap["ttl"])
            await self.r.sadd(self._ukey(user_id), snap["sid"])
            n += 1
        return n

    async def set_mfa_all(self, user_id: str, flag: bool) -> dict[str, str]:
        """Set the MFA flag on every session. Returns the previous flags {sid: '0'|'1'}."""
        previous: dict[str, str] = {}
        for sid in await self.list_for_user(user_id):
            data = await self.get(sid)
            previous[sid] = (data or {}).get("mfa", "0")
            await self.r.hset(self._key(sid), "mfa", "1" if flag else "0")
        return previous

    async def restore_mfa(self, previous: dict[str, str]) -> None:
        for sid, val in previous.items():
            await self.set_field(sid, "mfa", val)


class RiskStore:
    def __init__(self, redis) -> None:
        self.r = redis

    async def get(self, user_id: str) -> tuple[float, float] | None:
        data = await self.r.hgetall(f"risk:{user_id}")
        if not data:
            return None
        d = {_s(k): _s(v) for k, v in data.items()}
        return float(d["score"]), float(d["ts"])

    async def set(self, user_id: str, score: float, ts: float) -> None:
        await self.r.hset(f"risk:{user_id}", mapping={"score": score, "ts": ts})

    async def delete(self, user_id: str) -> None:
        await self.r.delete(f"risk:{user_id}")


class LastLoginStore:
    def __init__(self, redis) -> None:
        self.r = redis

    async def get(self, user_id: str) -> dict[str, float] | None:
        data = await self.r.hgetall(f"lastlogin:{user_id}")
        if not data:
            return None
        d = {_s(k): _s(v) for k, v in data.items()}
        return {"ts": float(d["ts"]), "lat": float(d["lat"]), "lon": float(d["lon"])}

    async def set(self, user_id: str, ts: float, lat: float, lon: float) -> None:
        await self.r.hset(f"lastlogin:{user_id}", mapping={"ts": ts, "lat": lat, "lon": lon})


class PendingQueue:
    """Held logins/actions awaiting an analyst. DB rows are authoritative; this is the fast
    queue plus the expiry index the sweeper uses."""

    INDEX = "pending_approvals"

    def __init__(self, redis) -> None:
        self.r = redis

    async def add(self, event_id: int, expires_at_epoch: float, ttl_seconds: int) -> None:
        await self.r.set(f"pending_login:{event_id}", "1", ex=max(ttl_seconds, 1))
        await self.r.zadd(self.INDEX, {str(event_id): expires_at_epoch})

    async def remove(self, event_id: int) -> None:
        await self.r.delete(f"pending_login:{event_id}")
        await self.r.zrem(self.INDEX, str(event_id))

    async def due(self, now_epoch: float) -> list[int]:
        return [int(_s(x)) for x in await self.r.zrangebyscore(self.INDEX, "-inf", now_epoch)]

    async def size(self) -> int:
        return int(await self.r.zcard(self.INDEX))


class RateLimiter:
    """Sliding-window counter, used to cap automatic disruptive actions."""

    def __init__(self, redis, key: str = "ratelimit:auto_disruptive") -> None:
        self.r = redis
        self.key = key

    async def count(self, window_seconds: int, now: float | None = None) -> int:
        now = now if now is not None else time.time()
        await self.r.zremrangebyscore(self.key, "-inf", now - window_seconds)
        return int(await self.r.zcard(self.key))

    async def hit(self, member: str, now: float | None = None) -> None:
        now = now if now is not None else time.time()
        await self.r.zadd(self.key, {member: now})
        await self.r.expire(self.key, 3600)


class AuthThrottle:
    """Counts failed sign-in / MFA attempts per key in a fixed window (Redis INCR + EXPIRE).

    Once a key reaches `max_failures`, `blocked()` returns the seconds left in the window and callers refuse the
    attempt without checking the credential, so passwords and 6-digit codes cannot be guessed at speed. A success
    clears the key. The block is temporary by design: a permanent lock would let anyone lock out any account.
    """

    PREFIX = "authfail:"

    def __init__(self, redis, max_failures: int = 5, window_seconds: int = 900) -> None:
        self.r = redis
        self.max_failures = max(1, int(max_failures))
        self.window_seconds = max(1, int(window_seconds))

    def _k(self, key: str) -> str:
        return self.PREFIX + key

    async def blocked(self, key: str) -> int:
        raw = await self.r.get(self._k(key))
        if raw is None or int(_s(raw)) < self.max_failures:
            return 0
        ttl = await self.r.ttl(self._k(key))
        return max(int(ttl), 1) if ttl is not None and int(ttl) > 0 else self.window_seconds

    async def fail(self, key: str) -> int:
        n = int(await self.r.incr(self._k(key)))
        if n == 1:
            await self.r.expire(self._k(key), self.window_seconds)
        return n

    async def clear(self, key: str) -> None:
        await self.r.delete(self._k(key))


class MemoryAuthThrottle:
    """Same interface as AuthThrottle, kept in process memory. Used only when Redis/IAM is unavailable."""

    def __init__(self, max_failures: int = 5, window_seconds: int = 900) -> None:
        self.max_failures = max(1, int(max_failures))
        self.window_seconds = max(1, int(window_seconds))
        self._d: dict[str, tuple[int, float]] = {}

    def _get(self, key: str) -> tuple[int, float]:
        n, until = self._d.get(key, (0, 0.0))
        if until and until <= time.time():
            self._d.pop(key, None)
            return 0, 0.0
        return n, until

    async def blocked(self, key: str) -> int:
        n, until = self._get(key)
        return max(int(until - time.time()), 1) if n >= self.max_failures else 0

    async def fail(self, key: str) -> int:
        n, until = self._get(key)
        self._d[key] = (n + 1, until or time.time() + self.window_seconds)
        return n + 1

    async def clear(self, key: str) -> None:
        self._d.pop(key, None)


class SocSessionStore:
    """Server-side SOC operator sessions (Phase D3.1). Separate key space from employee sessions (`sess:*`).

    socsess:<sid>          hash: username, role (at sign-in), refresh_jti (the only refresh token currently valid),
                           created; expires with the refresh-token lifetime
    socsess_user:<user>    set of that operator's session ids (for revoke-all)
    """

    def __init__(self, redis) -> None:
        self.r = redis

    @staticmethod
    def _key(sid: str) -> str:
        return f"socsess:{sid}"

    @staticmethod
    def _ukey(username: str) -> str:
        return f"socsess_user:{username}"

    async def create(self, sid: str, username: str, role: str, refresh_jti: str, ttl_seconds: int) -> None:
        await self.r.hset(self._key(sid), mapping={"username": username, "role": role, "refresh_jti": refresh_jti,
                                                   "created": str(time.time())})
        await self.r.expire(self._key(sid), ttl_seconds)
        await self.r.sadd(self._ukey(username), sid)
        await self.r.expire(self._ukey(username), ttl_seconds)

    async def get(self, sid: str) -> dict[str, str] | None:
        data = await self.r.hgetall(self._key(sid))
        return {_s(k): _s(v) for k, v in data.items()} if data else None

    async def rotate_refresh(self, sid: str, expected_jti: str, new_jti: str) -> bool:
        """Atomically replace the session's refresh jti, but only if the presented one is the current one."""
        key = self._key(sid)
        async with self.r.pipeline(transaction=True) as pipe:
            while True:
                try:
                    await pipe.watch(key)
                    current = await pipe.hget(key, "refresh_jti")
                    if current is None or _s(current) != expected_jti:
                        await pipe.unwatch()
                        return False
                    pipe.multi()
                    pipe.hset(key, "refresh_jti", new_jti)
                    await pipe.execute()
                    return True
                except Exception as exc:          # WatchError: retry; anything else propagates
                    if type(exc).__name__ != "WatchError":
                        raise

    async def revoke(self, sid: str) -> bool:
        data = await self.get(sid)
        removed = bool(await self.r.delete(self._key(sid)))
        if data:
            await self.r.srem(self._ukey(data["username"]), sid)
        return removed

    async def revoke_all(self, username: str) -> int:
        sids = [_s(x) for x in await self.r.smembers(self._ukey(username))]
        n = 0
        for sid in sids:
            n += int(bool(await self.r.delete(self._key(sid))))
        await self.r.delete(self._ukey(username))
        return n


class WsTicketStore:
    """Single-use WebSocket tickets (Phase D3.2). Only the SHA-256 of a ticket is stored, with a short TTL.

    wsticket:<sha256(ticket)> -> json {username, sid, origin}; consumed atomically (GETDEL), so a ticket works once.
    """

    PREFIX = "wsticket:"

    def __init__(self, redis) -> None:
        self.r = redis

    @staticmethod
    def _digest(ticket: str) -> str:
        import hashlib
        return hashlib.sha256(ticket.encode("utf-8")).hexdigest()

    async def issue(self, username: str, sid: str, origin: str | None, ttl_seconds: int) -> str:
        import secrets
        ticket = secrets.token_urlsafe(32)
        await self.r.set(self.PREFIX + self._digest(ticket),
                         json.dumps({"username": username, "sid": sid, "origin": origin}), ex=ttl_seconds)
        return ticket

    async def consume(self, ticket: str) -> dict[str, Any] | None:
        key = self.PREFIX + self._digest(ticket)
        try:
            raw = await self.r.getdel(key)
        except Exception:                                   # servers/clients without GETDEL
            async with self.r.pipeline(transaction=True) as pipe:
                pipe.get(key)
                pipe.delete(key)
                raw, _ = await pipe.execute()
        return json.loads(_s(raw)) if raw else None


class EventBus:
    """Publishes dashboard events to Redis pub/sub; the WebSocket endpoint relays them."""

    def __init__(self, redis) -> None:
        self.r = redis

    async def publish(self, event_type: str, payload: dict[str, Any]) -> None:
        try:
            await self.r.publish(EVENT_CHANNEL, json.dumps({"type": event_type, "data": payload}, default=str))
        except Exception as exc:  # the bus is best-effort; never fail a security decision on it
            logger.warning("event publish failed", error=str(exc), event=event_type)

    async def subscribe(self) -> AsyncIterator[dict[str, Any]]:
        pubsub = self.r.pubsub()
        await pubsub.subscribe(EVENT_CHANNEL)
        try:
            while True:
                msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if msg is None:
                    yield {}          # heartbeat tick so callers can check for disconnects
                    continue
                try:
                    yield json.loads(_s(msg["data"]))
                except ValueError:
                    continue
        finally:
            await pubsub.unsubscribe(EVENT_CHANNEL)
            await pubsub.aclose()


class SocMfaChallengeStore:
    """Short-lived MFA challenges for SOC operators (Phase D3.3). Only the SHA-256 of a challenge is a key.

    socmfach:<sha256>        hash: username, kind (verify | enroll), attempts, plus for `enroll` the pending secret
                             (encrypted by the caller) and the enrollment-code row id; expires after its TTL.
    socmfach_lock:<sha256>   held for a few seconds while one request checks a code, so two concurrent requests can
                             never both pass the same challenge (the loser is told the challenge is busy/used).
    """

    PREFIX = "socmfach:"
    LOCK = "socmfach_lock:"

    def __init__(self, redis) -> None:
        self.r = redis

    @staticmethod
    def _h(challenge: str) -> str:
        import hashlib
        return hashlib.sha256((challenge or "").encode("utf-8")).hexdigest()

    async def issue(self, username: str, kind: str, ttl_seconds: int, extra: dict[str, str] | None = None) -> str:
        import secrets
        challenge = secrets.token_urlsafe(32)
        key = self.PREFIX + self._h(challenge)
        await self.r.hset(key, mapping={"username": username, "kind": kind, "attempts": "0", **(extra or {})})
        await self.r.expire(key, ttl_seconds)
        return challenge

    async def get(self, challenge: str) -> dict[str, str] | None:
        data = await self.r.hgetall(self.PREFIX + self._h(challenge))
        return {_s(k): _s(v) for k, v in data.items()} if data else None

    async def claim(self, challenge: str, hold_seconds: int = 10) -> bool:
        """Exclusive right to check a code for this challenge (SET NX). False = another request holds it."""
        return bool(await self.r.set(self.LOCK + self._h(challenge), "1", nx=True, ex=hold_seconds))

    async def release(self, challenge: str) -> None:
        await self.r.delete(self.LOCK + self._h(challenge))

    async def fail(self, challenge: str, max_attempts: int) -> int:
        """Count a wrong code; at the limit the challenge is destroyed. Returns the attempts so far."""
        key = self.PREFIX + self._h(challenge)
        n = int(await self.r.hincrby(key, "attempts", 1))
        if n >= max_attempts:
            await self.r.delete(key)
        return n

    async def consume(self, challenge: str) -> bool:
        """Destroy the challenge after success. True only for the caller that actually deleted it."""
        return bool(await self.r.delete(self.PREFIX + self._h(challenge)))
