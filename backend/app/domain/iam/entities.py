"""Small value objects and API schemas for the IAM layer."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

from backend.app.domain.iam.enums import Severity, SocRole


@dataclass(frozen=True)
class Operator:
    """An authenticated SOC dashboard user."""
    username: str
    role: SocRole
    org_user_id: str | None = None

    @property
    def rank(self) -> int:
        return self.role.rank


SYSTEM_ACTOR = "system"


class IamError(Exception):
    """Base class for domain errors that map to HTTP responses."""
    status_code = 400

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code


class NotFound(IamError):
    status_code = 404


class Forbidden(IamError):
    status_code = 403


class Conflict(IamError):
    status_code = 409


# ----------------------------------------------------------------------- ingestion contract

class IngestAlert(BaseModel):
    """The contract between the detection models and the IAM service."""
    alert_id: str | None = Field(None, description="Idempotency key from the model side")
    user: str
    threat_type: str
    severity: Severity
    risk_score: float = Field(..., ge=0, le=100)
    timestamp: datetime | None = None
    source_ip: str = ""
    device: str = ""
    location: str = ""
    indicators: list[str] = Field(default_factory=list)
    model: str = ""
    confidence: float | None = Field(None, ge=0, le=1)
    features: dict[str, Any] = Field(default_factory=dict)

    @field_validator("severity", mode="before")
    @classmethod
    def _lower(cls, v: Any) -> Any:
        return v.lower() if isinstance(v, str) else v
