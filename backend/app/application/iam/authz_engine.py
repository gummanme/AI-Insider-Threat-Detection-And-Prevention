"""RBAC + ABAC evaluation. Pure: the caller loads the subject and persists the decision."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from backend.app.domain.iam.enums import AccountState
from backend.app.domain.iam.policy import AbacCondition, AuthzPolicy, ResourceDef


@dataclass
class AuthzSubject:
    user_id: str
    account_state: str = AccountState.ACTIVE.value
    job_role: str = ""
    functional_unit: str = ""
    department: str = ""
    risk: float = 0.0
    roles: set[str] = field(default_factory=set)            # active (unexpired, unrevoked) roles
    restrictions: list[tuple[str, dict]] = field(default_factory=list)
    device_trust: str = "trusted"
    device_blocked: bool = False
    session_mfa: bool = False
    work_start_hour: int = 7
    work_end_hour: int = 19
    approved_hold: bool = False        # an analyst already approved this exact request


@dataclass
class AuthzResult:
    decision: str            # allow | deny | step_up | hold
    reason: str
    rule: str = ""
    resource_group: str = ""

    @property
    def allow(self) -> bool:
        return self.decision == "allow"


def resolve_resource(policy: AuthzPolicy, resource: str) -> ResourceDef:
    found = policy.resources.get(resource)
    if found is not None:
        return found
    return ResourceDef(department="*", group=resource, sensitive=False)


def _compare(actual: Any, op: str, expected: Any) -> bool:
    try:
        if op == "eq":
            return actual == expected
        if op == "ne":
            return actual != expected
        if op == "in":
            return actual in expected
        if op == "not_in":
            return actual not in expected
        if op == "lt":
            return actual < expected
        if op == "lte":
            return actual <= expected
        if op == "gt":
            return actual > expected
        if op == "gte":
            return actual >= expected
        if op == "between":
            return expected[0] <= actual < expected[1]
    except TypeError:
        return False
    return False


def _attr(namespace: dict[str, dict[str, Any]], path: str) -> Any:
    head, _, tail = path.partition(".")
    return namespace.get(head, {}).get(tail)


def build_namespace(subject: AuthzSubject, now: datetime, context: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        "user": {
            "id": subject.user_id, "department": subject.department,
            "functional_unit": subject.functional_unit, "job_role": subject.job_role,
            "risk": subject.risk, "account_state": subject.account_state,
        },
        "device": {"trust": subject.device_trust, "blocked": subject.device_blocked},
        "env": {"hour": now.hour, "weekday": now.weekday()},
        "session": {"mfa": subject.session_mfa},
        "context": context,
    }


def check_condition(cond: AbacCondition, namespace: dict[str, dict[str, Any]]) -> bool:
    return _compare(_attr(namespace, cond.attr), cond.op, cond.value)


def _in_allowed_hours(hour: int, window: list[int]) -> bool:
    start, end = window
    return start <= hour < end if start <= end else (hour >= start or hour < end)


def evaluate(
    policy: AuthzPolicy,
    subject: AuthzSubject,
    action: str,
    resource: str,
    now: datetime,
    context: dict[str, Any] | None = None,
) -> AuthzResult:
    context = context or {}
    res = resolve_resource(policy, resource)
    group = res.group or resource

    if subject.account_state in (AccountState.SUSPENDED.value, AccountState.TERMINATED.value):
        return AuthzResult("deny", f"Account is {subject.account_state}", "account_state", group)
    if subject.device_blocked:
        return AuthzResult("deny", "Request comes from a blocked device", "device_blocked", group)

    perm = policy.permissions.get(action)
    if perm is None:
        return AuthzResult("deny", f"Unknown action '{action}'", "unknown_action", group)

    matched = subject.roles.intersection(perm.roles)
    if not matched:
        return AuthzResult("deny", f"No role grants '{action}' (needs one of {', '.join(perm.roles)})",
                           "rbac", group)

    # ---- restrictions placed by the prevention layer ----------------------------
    for kind, value in subject.restrictions:
        if kind == "blocked_category" and perm.category and value.get("category") == perm.category:
            return AuthzResult("deny", f"Category '{perm.category}' is blocked for this user (security restriction)",
                               "restriction:blocked_category", group)
        if kind == "denied_group":
            groups = value.get("groups", [])
            if group in groups or (res.sensitive and "sensitive" in groups):
                return AuthzResult("deny", f"Access to {group} is restricted for this user (security restriction)",
                                   "restriction:denied_group", group)
        if kind == "time_deny" and value.get("resource_group") in (group, resource):
            window = value.get("allow_hours")
            if window == "baseline" or window is None:
                window = [subject.work_start_hour, subject.work_end_hour]
            if not _in_allowed_hours(now.hour, window):
                return AuthzResult("deny", f"{group} is not accessible outside {window[0]:02d}:00-{window[1]:02d}:00 "
                                   "for this user (security restriction)", "restriction:time_deny", group)

    namespace = build_namespace(subject, now, context)

    # ---- department scope --------------------------------------------------------
    if perm.scope == "own_department" and res.department not in ("*", subject.functional_unit):
        cross = policy.cross_department
        if subject.risk < cross.hold_below_risk and not subject.approved_hold:
            return AuthzResult("hold", f"Accessed outside own department ({res.department}); "
                               "held for analyst approval", "scope:cross_department", group)
        if not subject.approved_hold:
            return AuthzResult("deny", f"Accessed outside own department ({res.department})",
                               "scope:cross_department", group)

    # ---- ABAC ---------------------------------------------------------------------
    for cond in perm.abac:
        if not check_condition(cond, namespace):
            msg = cond.message or f"attribute rule failed: {cond.attr} {cond.op} {cond.value}"
            return AuthzResult("deny", msg, f"abac:{cond.attr}", group)

    # ---- step-up for sensitive actions --------------------------------------------
    if (perm.sensitive or res.sensitive) and not subject.session_mfa:
        flagged = subject.account_state == AccountState.STEP_UP_REQUIRED.value or any(
            k == "step_up" for k, _ in subject.restrictions)
        if flagged:
            return AuthzResult("step_up", "MFA re-verification required for sensitive action", "step_up", group)

    return AuthzResult("allow", f"Allowed via role {sorted(matched)[0]}", "rbac", group)
