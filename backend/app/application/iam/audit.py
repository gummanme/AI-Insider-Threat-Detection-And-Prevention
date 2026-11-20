"""Hash-chained, append-only audit log.

Each entry stores `prev_hash` (the hash of the entry before it) and its own `hash`, a
SHA-256 over the canonical JSON of its content plus `prev_hash`. Editing, deleting or
re-ordering any past row breaks every hash after it, which `verify_chain` detects.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.domain.iam.clock import utcnow
from backend.app.infrastructure.iam.db_models import AuditLogEntry

GENESIS_HASH = "0" * 64
_PG_AUDIT_LOCK_KEY = 7_001_001


def canonical(content: dict[str, Any]) -> str:
    return json.dumps(content, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=True)


def compute_hash(prev_hash: str, content: dict[str, Any]) -> str:
    return hashlib.sha256((prev_hash + canonical(content)).encode("utf-8")).hexdigest()


def entry_content(row: AuditLogEntry) -> dict[str, Any]:
    return {
        "ts": row.ts.isoformat(timespec="microseconds"),
        "actor": row.actor,
        "actor_type": row.actor_type,
        "event_type": row.event_type,
        "subject": row.subject,
        "detail": row.detail,
        "automatic": bool(row.automatic),
        "alert_id": row.alert_id,
        "rule": row.rule,
    }


@dataclass
class ChainReport:
    ok: bool
    checked: int
    first_bad_seq: int | None = None
    problem: str = ""


class AuditService:
    """Writes entries inside the caller's transaction. The caller serialises writers
    (the IAM container's write lock, plus a PostgreSQL advisory lock taken here)."""

    async def append(
        self,
        session: AsyncSession,
        *,
        event_type: str,
        actor: str = "system",
        actor_type: str = "system",
        subject: str = "",
        detail: dict[str, Any] | None = None,
        automatic: bool = True,
        alert_id: int | None = None,
        rule: str = "",
        ts: datetime | None = None,
    ) -> AuditLogEntry:
        if session.bind is not None and session.bind.dialect.name == "postgresql":
            await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _PG_AUDIT_LOCK_KEY})
        last = (await session.execute(
            select(AuditLogEntry.hash).order_by(AuditLogEntry.seq.desc()).limit(1)
        )).scalar_one_or_none()
        prev = last or GENESIS_HASH
        row = AuditLogEntry(
            ts=ts or utcnow(), actor=actor, actor_type=actor_type, event_type=event_type,
            subject=subject, detail=json.loads(canonical(detail or {})), automatic=automatic, alert_id=alert_id,
            rule=rule, prev_hash=prev, hash="",
        )
        row.hash = compute_hash(prev, entry_content(row))
        session.add(row)
        await session.flush()
        return row

    async def verify_chain(self, session: AsyncSession) -> ChainReport:
        prev = GENESIS_HASH
        checked = 0
        expected_seq: int | None = None
        result = await session.stream_scalars(select(AuditLogEntry).order_by(AuditLogEntry.seq))
        async for row in result:
            checked += 1
            if expected_seq is not None and row.seq != expected_seq:
                return ChainReport(False, checked, row.seq, "gap in sequence (row deleted?)")
            expected_seq = row.seq + 1
            if row.prev_hash != prev:
                return ChainReport(False, checked, row.seq, "prev_hash does not match previous entry")
            if compute_hash(prev, entry_content(row)) != row.hash:
                return ChainReport(False, checked, row.seq, "entry content does not match its hash")
            prev = row.hash
        return ChainReport(True, checked)
