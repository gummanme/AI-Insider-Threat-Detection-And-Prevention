"""Enumerations shared by the IAM / prevention bounded context."""
from enum import Enum


class StrEnum(str, Enum):
    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.value


class AccountState(StrEnum):
    ACTIVE = "active"
    STEP_UP_REQUIRED = "step_up_required"
    RESTRICTED = "restricted"
    SUSPENDED = "suspended"
    TERMINATED = "terminated"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)


class AlertStatus(StrEnum):
    OPEN = "open"
    CONTAINED = "contained"
    DISMISSED = "dismissed"


class ActionType(StrEnum):
    MONITOR = "monitor"                       # flag: step-up MFA on next sensitive action
    RESTRICT_RESOURCES = "restrict_resources"  # revoke access to sensitive resource groups
    BLOCK_CATEGORY = "block_category"          # removable_media | cloud_upload | download | share
    TIME_DENY = "time_deny"                    # deny resource group outside given hours
    REVOKE_ELEVATED = "revoke_elevated"        # revoke JIT / privileged roles
    TERMINATE_SESSIONS = "terminate_sessions"
    FORCE_MFA = "force_mfa"
    BLOCK_DEVICE = "block_device"
    HOLD_DEVICE_LOGINS = "hold_device_logins"
    LOCK_ACCOUNT = "lock_account"              # temporary login lock (restricted state)
    SUSPEND_ACCOUNT = "suspend_account"
    NOTIFY_ANALYST = "notify_analyst"


# Actions that interrupt the user's work. They are rate-limited when automatic.
DISRUPTIVE_ACTIONS = frozenset({
    ActionType.TERMINATE_SESSIONS,
    ActionType.SUSPEND_ACCOUNT,
    ActionType.LOCK_ACCOUNT,
    ActionType.BLOCK_DEVICE,
})


class ActionStatus(StrEnum):
    PENDING = "pending"        # waiting for analyst confirmation / second approver
    EXECUTED = "executed"
    UNDONE = "undone"
    REJECTED = "rejected"
    EXPIRED = "expired"
    FAILED = "failed"


class LoginDecision(StrEnum):
    ALLOW = "allow"
    STEP_UP = "step_up"
    HOLD = "hold"
    DENY = "deny"


class ApprovalStatus(StrEnum):
    AUTO = "auto"
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"


class SocRole(StrEnum):
    ANALYST = "soc_analyst"
    LEAD = "soc_lead"
    ADMIN = "admin"

    @property
    def rank(self) -> int:
        return {"soc_analyst": 1, "soc_lead": 2, "admin": 3}[self.value]
