"""Typed models for the YAML response policy and authz policy."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

from backend.app.domain.iam.enums import ActionType


class PolicyAction(BaseModel):
    type: ActionType
    params: dict[str, Any] = Field(default_factory=dict)
    confirm: bool = False          # staged for analyst confirmation instead of executing


class Tier(BaseModel):
    name: str
    min_risk: float
    max_risk: float
    actions: list[PolicyAction] = Field(default_factory=list)

    @model_validator(mode="after")
    def _range(self) -> "Tier":
        if self.max_risk <= self.min_risk:
            raise ValueError(f"tier {self.name}: max_risk must be greater than min_risk")
        return self


class Escalation(BaseModel):
    window_minutes: int = 120
    lock_after_additional: int = 3
    action: PolicyAction


class Playbook(BaseModel):
    actions: list[PolicyAction] = Field(default_factory=list)
    escalate: Escalation | None = None


class RiskConfig(BaseModel):
    half_life_hours: float = 24.0
    carry_over: float = 0.25


class RateLimit(BaseModel):
    window_seconds: int = 60
    max_auto_disruptive: int = 10


class TwoPerson(BaseModel):
    privileged_job_roles: list[str] = Field(default_factory=list)


class Safeguards(BaseModel):
    rate_limit: RateLimit = Field(default_factory=RateLimit)
    suspension_confirm_ttl_seconds: int = 900
    two_person: TwoPerson = Field(default_factory=TwoPerson)
    required_role: dict[str, str] = Field(default_factory=lambda: {"default": "soc_analyst"})
    critical_requires: str = "soc_lead"


class ResponsePolicy(BaseModel):
    version: int = 1
    risk: RiskConfig = Field(default_factory=RiskConfig)
    cumulative: bool = True
    tiers: list[Tier]
    severity_overrides: dict[str, str] = Field(default_factory=dict)
    playbooks: dict[str, Playbook] = Field(default_factory=dict)
    # Minimum rolling user risk at which threat playbooks add their actions. 0 (default) applies playbooks to every
    # alert, as before. The offline replay on CERT (eval/policy_replay.py) showed that with weak detectors most
    # blocking actions came from playbooks fired by medium-risk alerts; a value such as 70 restricts playbooks to
    # users already in the "restrict" tier.
    playbook_min_risk: float = Field(default=0.0, ge=0.0, le=100.0)
    safeguards: Safeguards = Field(default_factory=Safeguards)

    @field_validator("tiers")
    @classmethod
    def _sorted(cls, v: list[Tier]) -> list[Tier]:
        if not v:
            raise ValueError("at least one tier is required")
        return sorted(v, key=lambda t: t.min_risk)

    @model_validator(mode="after")
    def _overrides_reference_tiers(self) -> "ResponsePolicy":
        names = {t.name for t in self.tiers}
        for sev, tier in self.severity_overrides.items():
            if tier not in names:
                raise ValueError(f"severity_overrides[{sev}] references unknown tier '{tier}'")
        return self


# --------------------------------------------------------------------------- authz

class AbacCondition(BaseModel):
    attr: str
    op: str
    value: Any = None
    message: str = ""

    @field_validator("op")
    @classmethod
    def _op(cls, v: str) -> str:
        allowed = {"eq", "ne", "in", "not_in", "lt", "lte", "gt", "gte", "between"}
        if v not in allowed:
            raise ValueError(f"unsupported operator '{v}'")
        return v


class PermissionDef(BaseModel):
    roles: list[str]
    category: str | None = None
    sensitive: bool = False
    scope: str | None = None
    abac: list[AbacCondition] = Field(default_factory=list)


class ResourceDef(BaseModel):
    department: str = "*"
    group: str = ""
    sensitive: bool = False


class CrossDepartment(BaseModel):
    hold_below_risk: float = 40
    hold_ttl_seconds: int = 600


class LoginWeights(BaseModel):
    new_country: float = 35
    impossible_travel: float = 60
    new_device: float = 20
    off_hours: float = 15
    risk_factor: float = 0.5


class LoginThresholds(BaseModel):
    step_up: float = 30
    hold: float = 60
    deny: float = 110


class LoginConfig(BaseModel):
    weights: LoginWeights = Field(default_factory=LoginWeights)
    thresholds: LoginThresholds = Field(default_factory=LoginThresholds)
    impossible_travel_kmh: float = 900
    min_travel_km: float = 150
    deny_when_user_risk_at_least: float = 95
    off_hours_grace_hours: int = 1


class AuthzPolicy(BaseModel):
    version: int = 1
    role_mapping: dict[str, list[str]]
    jit_roles: dict[str, dict[str, Any]] = Field(default_factory=dict)
    resources: dict[str, ResourceDef] = Field(default_factory=dict)
    permissions: dict[str, PermissionDef]
    cross_department: CrossDepartment = Field(default_factory=CrossDepartment)
    login: LoginConfig = Field(default_factory=LoginConfig)

    def roles_for_job(self, job_role: str) -> list[str]:
        return list(self.role_mapping.get(job_role, self.role_mapping.get("default", ["employee"])))
