"""Builds the object graph and runs the background workers."""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from datetime import timezone

import structlog
from sqlalchemy import select

from backend.app.application.iam.approvals import ApprovalService
from backend.app.application.iam.authz_service import AuthzService
from backend.app.application.iam.enforcement import EnforcementService
from backend.app.application.iam.iam_auth import IamAuthService
from backend.app.application.iam.ingest import IngestService
from backend.app.application.iam.soc_auth import SocAuthService
from backend.app.application.iam.soc_mfa import SocMfaService
from backend.app.domain.iam.clock import utcnow
from backend.app.domain.iam.entities import IngestAlert
from backend.app.infrastructure.iam.container import IamContainer
from backend.app.infrastructure.iam.db_models import OrgUserRole, UserRestriction

logger = structlog.get_logger("app.iam.runtime")

ALERT_STREAM = "alerts.in"


@dataclass
class IamRuntime:
    container: IamContainer
    enforcement: EnforcementService
    ingest: IngestService
    auth: IamAuthService
    authz: AuthzService
    approvals: ApprovalService
    soc_auth: SocAuthService
    soc_mfa: SocMfaService            # D3.3: operator MFA foundations (not enforced yet)
    tasks: list[asyncio.Task] = field(default_factory=list)
    # Phase B: shadow-mode detection (ShadowScoringService) or None when no model is loaded / DETECTION_MODE=off.
    shadow: object | None = None

    @classmethod
    def build(cls, container: IamContainer) -> "IamRuntime":
        enforcement = EnforcementService(container)
        return cls(
            container=container, enforcement=enforcement, ingest=IngestService(container, enforcement),
            auth=IamAuthService(container), authz=AuthzService(container), approvals=ApprovalService(container),
            soc_auth=SocAuthService(container), soc_mfa=SocMfaService(container),
        )

    # ---------------------------------------------------------------- workers
    async def sweep_once(self) -> dict[str, int]:
        """One pass of all time-based housekeeping. Also called directly by tests."""
        c = self.container
        async with c.write() as session:
            expired_logins = await self.auth.expire_due(session)
            expired_actions = await self.enforcement.expire_pending(session)

            now = utcnow()
            jit = (await session.execute(select(OrgUserRole).where(
                OrgUserRole.jit.is_(True), OrgUserRole.revoked.is_(False),
                OrgUserRole.expires_at.is_not(None), OrgUserRole.expires_at <= now))).scalars().all()
            for row in jit:
                row.revoked = True
                await c.audit.append(session, event_type="authz.jit_expired", subject=row.user_id,
                                     detail={"role": row.role, "role_grant_id": row.id}, rule="jit_expiry")
            locks = (await session.execute(select(UserRestriction).where(
                UserRestriction.active.is_(True), UserRestriction.expires_at.is_not(None),
                UserRestriction.expires_at <= now))).scalars().all()
            for row in locks:
                row.active = False
            await session.flush()
            # Phase D2: accounts held only by expired locks go back to their previous state (audited)
            restored = await self.enforcement.restore_expired_lock_states(session)
        return {"logins_expired": expired_logins, "actions_expired": expired_actions,
                "jit_expired": len(jit), "restrictions_expired": len(locks), "states_restored": len(restored)}

    async def _sweeper(self, interval: float) -> None:
        while True:
            try:
                await self.sweep_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.error("sweeper iteration failed", error=str(exc))
            await asyncio.sleep(interval)

    async def _stream_consumer(self) -> None:
        """Optional: consume model output from a Redis Stream (`XADD alerts.in * payload '<json>'`)."""
        r = self.container.redis
        last_id = "$"
        while True:
            try:
                resp = await r.xread({ALERT_STREAM: last_id}, block=2000, count=50)
                for _, entries in resp or []:
                    for entry_id, fields in entries:
                        last_id = entry_id.decode() if isinstance(entry_id, bytes) else entry_id
                        raw = fields.get(b"payload") or fields.get("payload")
                        try:
                            payload = IngestAlert.model_validate(json.loads(raw))
                            async with self.container.write() as session:
                                await self.ingest.ingest(session, payload)
                        except Exception as exc:
                            logger.error("stream alert rejected", error=str(exc))
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.error("stream consumer error", error=str(exc))
                await asyncio.sleep(2)

    def start_workers(self, *, sweep_interval: float = 5.0, stream: bool = False) -> None:
        self.tasks.append(asyncio.create_task(self._sweeper(sweep_interval), name="iam-sweeper"))
        if stream:
            self.tasks.append(asyncio.create_task(self._stream_consumer(), name="iam-alert-stream"))

    async def stop_workers(self) -> None:
        for t in self.tasks:
            t.cancel()
        for t in self.tasks:
            try:
                await t
            except (asyncio.CancelledError, Exception):
                pass
        self.tasks.clear()


def epoch(dt) -> float:
    return dt.replace(tzinfo=timezone.utc).timestamp()
