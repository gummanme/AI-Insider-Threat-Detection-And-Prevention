"""DB rows -> JSON for the dashboard."""
from __future__ import annotations

from typing import Any

from backend.app.domain.detection.test_data import is_test_alert
from backend.app.domain.iam.clock import iso
from backend.app.infrastructure.iam.db_models import (
    AccessEvent, EnforcementAction, SocAlert,
)

# The dashboard only knows three alert statuses.
_ALERT_STATUS = {"open": "open", "contained": "contained", "dismissed": "dismissed"}

ACTION_LABELS = {
    "monitor": "Step-up MFA on next sensitive action",
    "restrict_resources": "Restrict sensitive resources",
    "block_category": "Block category",
    "time_deny": "Time-based deny",
    "revoke_elevated": "Revoke elevated roles",
    "terminate_sessions": "Terminate sessions",
    "force_mfa": "Force MFA re-verify",
    "block_device": "Block device",
    "hold_device_logins": "Hold logins from device",
    "lock_account": "Lock account",
    "suspend_account": "Suspend account",
    "notify_analyst": "Notify analyst",
}


def action_text(a: EnforcementAction) -> str:
    base = ACTION_LABELS.get(a.action_type, a.action_type)
    extra = a.params.get("category") or a.params.get("resource_group") or a.params.get("device_id")
    return f"{base}: {extra}" if extra else base


def alert_dict(a: SocAlert, actions: list[EnforcementAction] | None = None) -> dict[str, Any]:
    d = {
        "id": a.id,
        "ext_id": a.ext_id,
        "time": iso(a.ts),
        "user": a.user_id,
        "threat": a.threat_type,
        "severity": a.severity,
        "score": round(a.risk_score),
        "status": _ALERT_STATUS.get(a.status, a.status),
        "source_ip": a.source_ip,
        "device": a.device,
        "location": a.location,
        "indicators": a.indicators or [],
        "model": a.model,
        "confidence": a.confidence,
        "user_risk": round(a.user_risk_after, 1),
        "is_test": is_test_alert(a.id, a.model, a.ext_id),
    }
    if actions is not None:
        d["actions"] = [action_dict(x) for x in actions]
    return d


def action_dict(a: EnforcementAction, alert: SocAlert | None = None) -> dict[str, Any]:
    d = {
        "id": a.id,
        "alert_id": a.alert_id,
        "user": a.user_id,
        "type": a.action_type,
        "text": action_text(a),
        "params": a.params or {},
        "status": a.status,
        "automatic": a.automatic,
        "rule": a.rule,
        "reason": a.reason,
        "requested_by": a.requested_by,
        "requires_approvals": a.requires_approvals,
        "required_role": a.required_role,
        "created_at": iso(a.created_at),
        "executed_at": iso(a.executed_at),
        "undone_at": iso(a.undone_at),
        "undone_by": a.undone_by,
        "expires_at": iso(a.expires_at),
        "result": a.result or {},
        "reversible": a.status == "executed",
    }
    if alert is not None:
        d["threat"] = alert.threat_type
        d["severity"] = alert.severity
    return d


def event_dict(e: AccessEvent) -> dict[str, Any]:
    reasons = e.reasons or []
    return {
        "id": e.id,
        "kind": e.kind,
        "time": iso(e.ts),
        "user": e.user_id,
        "activity": e.activity,
        "resource": e.resource,
        "ip": e.ip,
        "location": ", ".join(x for x in (e.city, e.country) if x),
        "device": e.device_id,
        "flagged": e.flagged,
        "reason": "; ".join(r["text"] for r in reasons),
        "reasons": reasons,
        "decision": e.status if e.status in ("pending", "approved", "denied", "expired") else None,
        "outcome": e.decision,
        "risk": round(e.risk_at_decision, 1),
        "expires_at": iso(e.expires_at),
        "resolved_by": e.resolved_by,
        "resolved_at": iso(e.resolved_at),
    }
