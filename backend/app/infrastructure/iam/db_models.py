"""SQLAlchemy models for the IAM / prevention layer.

Portable types only (JSON, String, Integer) so the same models run on PostgreSQL in
production and SQLite in the test-suite.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.domain.iam.clock import utcnow
from backend.app.infrastructure.database.connection import Base

JSONType = JSON


class OrgUser(Base):
    """A simulated employee, seeded from the CERT LDAP files."""
    __tablename__ = "org_users"

    user_id: Mapped[str] = mapped_column(String(16), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    email: Mapped[str] = mapped_column(String(255), index=True)
    job_role: Mapped[str] = mapped_column(String(64), default="")
    business_unit: Mapped[str] = mapped_column(String(8), default="")
    functional_unit: Mapped[str] = mapped_column(String(64), default="")
    department: Mapped[str] = mapped_column(String(64), default="")
    team: Mapped[str] = mapped_column(String(64), default="")
    supervisor: Mapped[str] = mapped_column(String(128), default="")
    supervisor_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    employment_status: Mapped[str] = mapped_column(String(16), default="active")
    termination_date: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    account_state: Mapped[str] = mapped_column(String(24), default="active", index=True)
    is_privileged: Mapped[bool] = mapped_column(Boolean, default=False)
    password_hash: Mapped[str] = mapped_column(String(128), default="")
    totp_secret: Mapped[str] = mapped_column(String(64), default="")
    # Last persisted rolling risk (authoritative copy lives in Redis).
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    # Company login summary (kept in step with login_history).
    first_login_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    login_count: Mapped[int] = mapped_column(Integer, default=0)


class OrgUserRole(Base):
    """RBAC role grants. JIT elevations carry an expiry."""
    __tablename__ = "org_user_roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("org_users.user_id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(64))
    jit: Mapped[bool] = mapped_column(Boolean, default=False)
    granted_by: Mapped[str] = mapped_column(String(64), default="system")
    reason: Mapped[str] = mapped_column(String(255), default="")
    granted_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class Device(Base):
    __tablename__ = "devices"

    device_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    owner_user_id: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    trust: Mapped[str] = mapped_column(String(16), default="trusted")  # trusted | unknown
    blocked: Mapped[bool] = mapped_column(Boolean, default=False)
    login_hold: Mapped[bool] = mapped_column(Boolean, default=False)


class UserBaseline(Base):
    __tablename__ = "user_baselines"

    user_id: Mapped[str] = mapped_column(String(16), primary_key=True)
    work_start_hour: Mapped[int] = mapped_column(Integer, default=7)
    work_end_hour: Mapped[int] = mapped_column(Integer, default=19)
    workdays: Mapped[Any] = mapped_column(JSONType, default=lambda: [0, 1, 2, 3, 4])
    known_devices: Mapped[Any] = mapped_column(JSONType, default=list)
    home_city: Mapped[str] = mapped_column(String(64), default="")
    home_country: Mapped[str] = mapped_column(String(8), default="US")
    home_lat: Mapped[float] = mapped_column(Float, default=0.0)
    home_lon: Mapped[float] = mapped_column(Float, default=0.0)
    known_countries: Mapped[Any] = mapped_column(JSONType, default=lambda: ["US"])
    logon_samples: Mapped[int] = mapped_column(Integer, default=0)


class AccessEvent(Base):
    """Login attempts and held actions. Feeds the 'User activity & login approval' tab."""
    __tablename__ = "access_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(12), default="login")  # login | action
    user_id: Mapped[str] = mapped_column(String(16), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    activity: Mapped[str] = mapped_column(String(128), default="Login")
    resource: Mapped[str] = mapped_column(String(128), default="")
    ip: Mapped[str] = mapped_column(String(45), default="")
    city: Mapped[str] = mapped_column(String(64), default="")
    country: Mapped[str] = mapped_column(String(8), default="")
    lat: Mapped[float | None] = mapped_column(Float, nullable=True)
    lon: Mapped[float | None] = mapped_column(Float, nullable=True)
    device_id: Mapped[str] = mapped_column(String(32), default="")
    decision: Mapped[str] = mapped_column(String(12), default="allow")   # LoginDecision
    reasons: Mapped[Any] = mapped_column(JSONType, default=list)         # [{code,text,weight}]
    flagged: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(12), default="auto", index=True)  # ApprovalStatus
    risk_at_decision: Mapped[float] = mapped_column(Float, default=0.0)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    session_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    claim_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    claimed: Mapped[bool] = mapped_column(Boolean, default=False)


class SocAlert(Base):
    __tablename__ = "soc_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ext_id: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True)
    user_id: Mapped[str] = mapped_column(String(16), index=True)
    threat_type: Mapped[str] = mapped_column(String(128))
    severity: Mapped[str] = mapped_column(String(10), index=True)
    risk_score: Mapped[float] = mapped_column(Float)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    source_ip: Mapped[str] = mapped_column(String(45), default="")
    device: Mapped[str] = mapped_column(String(32), default="")
    location: Mapped[str] = mapped_column(String(64), default="")
    indicators: Mapped[Any] = mapped_column(JSONType, default=list)
    model: Mapped[str] = mapped_column(String(128), default="")
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    features: Mapped[Any] = mapped_column(JSONType, default=dict)
    status: Mapped[str] = mapped_column(String(12), default="open", index=True)
    user_risk_after: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class EnforcementAction(Base):
    __tablename__ = "enforcement_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("soc_alerts.id", ondelete="SET NULL"), nullable=True, index=True)
    user_id: Mapped[str] = mapped_column(String(16), index=True)
    action_type: Mapped[str] = mapped_column(String(32), index=True)
    params: Mapped[Any] = mapped_column(JSONType, default=dict)
    status: Mapped[str] = mapped_column(String(12), default="pending", index=True)
    automatic: Mapped[bool] = mapped_column(Boolean, default=True)
    rule: Mapped[str] = mapped_column(String(128), default="")
    reason: Mapped[str] = mapped_column(String(255), default="")
    requested_by: Mapped[str] = mapped_column(String(64), default="system")
    requires_approvals: Mapped[int] = mapped_column(Integer, default=0)   # 0 = executes immediately
    required_role: Mapped[str] = mapped_column(String(16), default="soc_analyst")
    previous_state: Mapped[Any] = mapped_column(JSONType, default=dict)
    result: Mapped[Any] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    undone_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    undone_by: Mapped[str | None] = mapped_column(String(64), nullable=True)


class ActionApproval(Base):
    __tablename__ = "action_approvals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    action_id: Mapped[int] = mapped_column(ForeignKey("enforcement_actions.id", ondelete="CASCADE"), index=True)
    approver: Mapped[str] = mapped_column(String(64))
    approver_role: Mapped[str] = mapped_column(String(16), default="")
    decision: Mapped[str] = mapped_column(String(10), default="approve")  # approve | reject
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class UserRestriction(Base):
    """Active access restrictions. Rows are tied to the action that created them so
    an undo can switch them off again."""
    __tablename__ = "user_restrictions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String(16), index=True)
    kind: Mapped[str] = mapped_column(String(32))   # blocked_category | denied_group | time_deny | step_up | login_lock
    value: Mapped[Any] = mapped_column(JSONType, default=dict)
    action_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    __table_args__ = (Index("ix_user_restrictions_user_active", "user_id", "active"),)


class AuthzDecision(Base):
    __tablename__ = "authz_decisions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    user_id: Mapped[str] = mapped_column(String(16), index=True)
    action: Mapped[str] = mapped_column(String(64))
    resource: Mapped[str] = mapped_column(String(128))
    decision: Mapped[str] = mapped_column(String(12))   # allow | deny | step_up | hold
    reason: Mapped[str] = mapped_column(String(255), default="")
    rule: Mapped[str] = mapped_column(String(128), default="")
    risk: Mapped[float] = mapped_column(Float, default=0.0)
    context: Mapped[Any] = mapped_column(JSONType, default=dict)


class FalsePositiveFeedback(Base):
    """Labelled examples for retraining the detection models."""
    __tablename__ = "fp_feedback"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int] = mapped_column(Integer, index=True)
    user_id: Mapped[str] = mapped_column(String(16))
    threat_type: Mapped[str] = mapped_column(String(128))
    label: Mapped[str] = mapped_column(String(24), default="false_positive")
    features: Mapped[Any] = mapped_column(JSONType, default=dict)
    analyst: Mapped[str] = mapped_column(String(64))
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AuditLogEntry(Base):
    """Append-only, hash-chained. Each row stores the hash of the previous row."""
    __tablename__ = "audit_log"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(64))
    actor_type: Mapped[str] = mapped_column(String(12))        # system | analyst | user
    event_type: Mapped[str] = mapped_column(String(48), index=True)
    subject: Mapped[str] = mapped_column(String(64), default="")
    detail: Mapped[Any] = mapped_column(JSONType, default=dict)
    automatic: Mapped[bool] = mapped_column(Boolean, default=True)
    alert_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rule: Mapped[str] = mapped_column(String(128), default="")
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)


class SocOperator(Base):
    """Dashboard users (SOC staff). Separate from the simulated employee population."""
    __tablename__ = "soc_operators"

    username: Mapped[str] = mapped_column(String(64), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(128), default="")
    password_hash: Mapped[str] = mapped_column(String(128))
    role: Mapped[str] = mapped_column(String(16), default="soc_analyst")
    org_user_id: Mapped[str | None] = mapped_column(String(16), nullable=True)  # their own employee identity
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)


class LoginHistory(Base):
    """Every logon/logoff of every employee: who, when, on which device.

    Rows with source='cert' are the CERT dataset's logon.csv; source='iam' are logins made through this
    service. Together they are the per-employee company login record shown in the SOC console."""
    __tablename__ = "login_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String(16))
    ts: Mapped[datetime] = mapped_column(DateTime)
    device_id: Mapped[str] = mapped_column(String(32), default="")
    activity: Mapped[str] = mapped_column(String(8), default="Logon")      # Logon | Logoff
    source: Mapped[str] = mapped_column(String(8), default="cert")         # cert | iam
    ip: Mapped[str] = mapped_column(String(45), default="")

    __table_args__ = (
        Index("ix_login_history_user_ts", "user_id", "ts"),
        Index("ix_login_history_device_ts", "device_id", "ts"),
    )


class UserDevice(Base):
    """Which devices an employee has logged on to (one row per employee + device)."""
    __tablename__ = "user_devices"

    user_id: Mapped[str] = mapped_column(String(16), primary_key=True)
    device_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime)
    last_seen: Mapped[datetime] = mapped_column(DateTime)
    logon_count: Mapped[int] = mapped_column(Integer, default=0)
    is_primary: Mapped[bool] = mapped_column(Boolean, default=False)

    __table_args__ = (Index("ix_user_devices_device", "device_id"),)


# ------------------------------------------------------------------------------------------------ detection (Phase B)
class DetectionModelVersion(Base):
    """A detection model the backend can load, with its manifest (features, training cut-off, calibration,
    evidence and artefact sha256). `mode` is 'shadow': its output is recorded, never acted on."""
    __tablename__ = "detection_model_versions"

    version: Mapped[str] = mapped_column(String(64), primary_key=True)
    algorithm: Mapped[str] = mapped_column(String(128))
    artifact_sha256: Mapped[str] = mapped_column(String(64))
    features: Mapped[list] = mapped_column(JSONType, default=list)
    manifest: Mapped[dict] = mapped_column(JSONType, default=dict)
    mode: Mapped[str] = mapped_column(String(16), default="shadow")
    registered_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ShadowScore(Base):
    """One session scored in shadow mode: the score, calibrated risk, and what the system WOULD have done.
    Nothing here is an alert; no enforcement or risk change follows from these rows."""
    __tablename__ = "shadow_scores"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64))
    model_version: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[str] = mapped_column(String(16))
    device_id: Mapped[str] = mapped_column(String(32), default="")
    session_start: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    session_end: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    score: Mapped[float] = mapped_column(Float)
    risk: Mapped[float] = mapped_column(Float)
    would_alert: Mapped[bool] = mapped_column(Boolean, default=False)
    would_tier: Mapped[str] = mapped_column(String(32), default="")
    would_threat_type: Mapped[str] = mapped_column(String(128), default="")
    would_actions: Mapped[list] = mapped_column(JSONType, default=list)
    source: Mapped[str] = mapped_column(String(32), default="api")        # cert_replay | api | test
    scored_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    __table_args__ = (
        Index("ux_shadow_scores_session_version", "session_id", "model_version", unique=True),
        Index("ix_shadow_scores_user", "user_id"),
        Index("ix_shadow_scores_alert", "model_version", "would_alert"),
    )


# ------------------------------------------------------------------------------------------------ incidents (Phase C3)
class Incident(Base):
    """A case grouping one employee's related SOC alerts. Lifecycle rules: backend/app/domain/incidents.py."""
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="open")
    severity: Mapped[str] = mapped_column(String(16), default="low")
    max_risk: Mapped[float] = mapped_column(Float, default=0.0)
    title: Mapped[str] = mapped_column(String(255), default="")
    threat_types: Mapped[list] = mapped_column(JSONType, default=list)
    alert_count: Mapped[int] = mapped_column(Integer, default=0)
    first_alert_at: Mapped[datetime] = mapped_column(DateTime)
    last_alert_at: Mapped[datetime] = mapped_column(DateTime)
    assignee: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resolution: Mapped[str | None] = mapped_column(String(32), nullable=True)
    resolution_note: Mapped[str] = mapped_column(Text, default="")
    related_incident_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    closed_by: Mapped[str | None] = mapped_column(String(64), nullable=True)

    __table_args__ = (
        Index("ix_incidents_user_status", "user_id", "status"),
        Index("ix_incidents_status_last", "status", "last_alert_at"),
    )


class IncidentAlert(Base):
    """Membership of a SOC alert in an incident (an alert belongs to at most one incident)."""
    __tablename__ = "incident_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"))
    alert_id: Mapped[int] = mapped_column(Integer)
    added_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    __table_args__ = (
        Index("ux_incident_alerts_alert", "alert_id", unique=True),
        Index("ix_incident_alerts_incident", "incident_id"),
    )


class IncidentEvent(Base):
    """Timeline of an incident: created, alert_added, status, assigned, note, resolved, closed, reopened."""
    __tablename__ = "incident_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    actor: Mapped[str] = mapped_column(String(64), default="system")
    kind: Mapped[str] = mapped_column(String(32))
    detail: Mapped[dict] = mapped_column(JSONType, default=dict)

    __table_args__ = (Index("ix_incident_events_incident", "incident_id", "id"),)


# ------------------------------------------------------------------------------------------------ risk history (C4)
class RiskHistory(Base):
    """Every change of an employee's rolling risk score: before/after, cause and the alert behind it.

    The live value stays in Redis (it decays continuously); this table is the durable, explainable record of the steps.
    source='live' rows are written when the change happens; 'backfill' rows are reconstructed from stored alerts.
    is_test marks changes caused by test-generated alerts (they really changed risk, but are not genuine activity)."""
    __tablename__ = "risk_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String(16))
    ts: Mapped[datetime] = mapped_column(DateTime)                       # event time of the change
    recorded_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    risk_before: Mapped[float | None] = mapped_column(Float, nullable=True)   # decayed value just before; None = unknown
    risk_after: Mapped[float] = mapped_column(Float)
    delta: Mapped[float | None] = mapped_column(Float, nullable=True)
    cause: Mapped[str] = mapped_column(String(32))                       # alert | false_positive
    alert_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    alert_risk: Mapped[float | None] = mapped_column(Float, nullable=True)
    actor: Mapped[str] = mapped_column(String(64), default="system")
    source: Mapped[str] = mapped_column(String(16), default="live")      # live | backfill
    is_test: Mapped[bool] = mapped_column(Boolean, default=False)

    __table_args__ = (
        Index("ix_risk_history_user_ts", "user_id", "ts"),
        Index("ux_risk_history_alert_cause", "alert_id", "cause", unique=True),
    )


# ------------------------------------------------------------------------------------------ SOC operator MFA (D3.3)
class SocOperatorMfa(Base):
    """One row per SOC operator that has (or had) a TOTP authenticator.

    The secret is stored ONLY encrypted (AES-256-GCM, key from the environment, bound to the operator); `secret_kid`
    names the key. `last_used_step` is the newest 30-second TOTP step accepted: a code for that step or an older one is
    refused, so a code cannot be replayed. An admin reset clears the secret (row kept, reset_at/reset_by recorded)."""
    __tablename__ = "soc_operator_mfa"

    username: Mapped[str] = mapped_column(String(64), ForeignKey("soc_operators.username"), primary_key=True)
    secret_kid: Mapped[str | None] = mapped_column(String(16), nullable=True)
    secret_enc: Mapped[str | None] = mapped_column(String(512), nullable=True)      # base64url(nonce || ct || tag)
    enrolled_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_used_step: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reset_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    reset_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class SocRecoveryCode(Base):
    """Single-use recovery codes. Only a keyed hash is stored; the code is shown once when the batch is created.
    A new batch revokes the previous one (revoked_at); a use sets used_at with a conditional update (race safe)."""
    __tablename__ = "soc_recovery_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), ForeignKey("soc_operators.username"))
    batch: Mapped[str] = mapped_column(String(32))
    code_kid: Mapped[str] = mapped_column(String(16))
    code_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    __table_args__ = (
        Index("ix_soc_recovery_codes_username", "username"),
        Index("ux_soc_recovery_codes_hash", "username", "code_hash", unique=True),
    )


class SocMfaEnrollment(Base):
    """Admin-issued, one-time enrollment codes. Bound to one operator, time-limited, stored as a keyed hash.
    Issuing a new code revokes the operator's unused ones; enrollment marks the code used (conditional update)."""
    __tablename__ = "soc_mfa_enrollments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), ForeignKey("soc_operators.username"))
    token_kid: Mapped[str] = mapped_column(String(16))
    token_hash: Mapped[str] = mapped_column(String(64))
    issued_by: Mapped[str] = mapped_column(String(64))
    issued_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    __table_args__ = (
        Index("ix_soc_mfa_enrollments_username", "username"),
        Index("ux_soc_mfa_enrollments_hash", "token_hash", unique=True),
    )
