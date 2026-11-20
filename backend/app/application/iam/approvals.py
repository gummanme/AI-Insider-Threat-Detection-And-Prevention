"""Analyst resolution of held logins/actions (the 'User activity & login approval' tab)."""
from __future__ import annotations

import structlog

from backend.app.application.iam.serializers import event_dict
from backend.app.domain.iam.clock import utcnow
from backend.app.domain.iam.entities import Conflict, Forbidden, NotFound, Operator
from backend.app.domain.iam.enums import ApprovalStatus
from backend.app.infrastructure.iam.container import IamContainer
from backend.app.infrastructure.iam.db_models import AccessEvent

logger = structlog.get_logger("app.iam.approvals")


class ApprovalService:
    def __init__(self, container: IamContainer) -> None:
        self.c = container

    async def resolve(self, session, operator: Operator, event_id: int, approve: bool, note: str = "") -> AccessEvent:
        event = await session.get(AccessEvent, event_id)
        if event is None:
            raise NotFound(f"Unknown event {event_id}")
        if operator.org_user_id and operator.org_user_id == event.user_id:
            raise Forbidden("Analysts cannot approve or deny their own activity")
        if event.status == ApprovalStatus.PENDING.value and event.expires_at and event.expires_at <= utcnow():
            event.status = ApprovalStatus.EXPIRED.value       # too late: the timeout already denied it
            event.decision = "deny"
            await self.c.pending.remove(event.id)
        if event.status != ApprovalStatus.PENDING.value:
            raise Conflict(f"Event is already {event.status}")
        event.status = ApprovalStatus.APPROVED.value if approve else ApprovalStatus.DENIED.value
        event.decision = "allow" if approve else "deny"
        event.resolved_by, event.resolved_at = operator.username, utcnow()
        await self.c.pending.remove(event.id)
        await self.c.audit.append(
            session, event_type="auth.approval_approved" if approve else "auth.approval_denied",
            actor=operator.username, actor_type="analyst", subject=event.user_id, automatic=False,
            rule="manual:login_approval",
            detail={"event_id": event.id, "kind": event.kind, "activity": event.activity,
                    "reasons": event.reasons, "note": note})
        await self.c.emit("login.resolved", event_dict(event))
        logger.info("approval resolved", event_id=event.id, approved=approve, by=operator.username)
        return event
