"""Risk-adaptive login evaluation. Pure functions: easy to unit test."""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime

from backend.app.domain.iam.enums import AccountState, LoginDecision
from backend.app.domain.iam.policy import LoginConfig

EARTH_RADIUS_KM = 6371.0088


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi = p2 - p1
    dlmb = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dlmb / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(a)))


def travel_speed_kmh(lat1: float, lon1: float, t1: datetime, lat2: float, lon2: float, t2: datetime) -> tuple[float, float]:
    """(distance_km, speed_kmh) between two geo-tagged events."""
    km = haversine_km(lat1, lon1, lat2, lon2)
    hours = abs((t2 - t1).total_seconds()) / 3600.0
    if hours <= 0:
        return km, math.inf if km > 0 else 0.0
    return km, km / hours


@dataclass
class LoginContext:
    user_id: str
    ts: datetime
    ip: str = ""
    country: str = ""
    city: str = ""
    lat: float | None = None
    lon: float | None = None
    device_id: str = ""


@dataclass
class LoginSubject:
    """Everything the evaluator needs to know about the user."""
    account_state: str = AccountState.ACTIVE.value
    risk: float = 0.0
    known_devices: list[str] = field(default_factory=list)
    known_countries: list[str] = field(default_factory=lambda: ["US"])
    work_start_hour: int = 7
    work_end_hour: int = 19
    workdays: list[int] = field(default_factory=lambda: [0, 1, 2, 3, 4])
    last_login_ts: datetime | None = None
    last_login_lat: float | None = None
    last_login_lon: float | None = None
    device_blocked: bool = False
    device_hold: bool = False
    step_up_flagged: bool = False


@dataclass
class Reason:
    code: str
    text: str
    weight: float = 0.0

    def as_dict(self) -> dict:
        return {"code": self.code, "text": self.text, "weight": self.weight}


@dataclass
class LoginAssessment:
    decision: LoginDecision
    score: float
    reasons: list[Reason]

    @property
    def flagged(self) -> bool:
        return self.decision != LoginDecision.ALLOW or any(r.weight > 0 for r in self.reasons)

    @property
    def headline(self) -> str:
        return self.reasons[0].text if self.reasons else ""


def _outside_hours(ts: datetime, subject: LoginSubject, grace: int) -> bool:
    if ts.weekday() not in subject.workdays:
        return True
    start = subject.work_start_hour - grace
    end = subject.work_end_hour + grace
    hour = ts.hour + ts.minute / 60.0
    return hour < start or hour >= end


def assess_login(ctx: LoginContext, subject: LoginSubject, cfg: LoginConfig) -> LoginAssessment:
    reasons: list[Reason] = []
    w = cfg.weights

    # ---- hard stops --------------------------------------------------------------
    if subject.account_state in (AccountState.TERMINATED.value, AccountState.SUSPENDED.value):
        reasons.append(Reason("account_" + subject.account_state, f"Account is {subject.account_state}", 100))
        return LoginAssessment(LoginDecision.DENY, 100, reasons)
    if subject.risk >= cfg.deny_when_user_risk_at_least:
        reasons.append(Reason("risk_critical", f"User risk score {subject.risk:.0f} is critical", 100))
        return LoginAssessment(LoginDecision.DENY, 100, reasons)
    if subject.device_hold:
        reasons.append(Reason("device_hold", "Logins from this device are held for analyst approval", 100))
        return LoginAssessment(LoginDecision.HOLD, 100, reasons)
    if subject.device_blocked:
        reasons.append(Reason("device_blocked", "Device is blocked", 100))
        return LoginAssessment(LoginDecision.DENY, 100, reasons)

    # ---- soft signals ------------------------------------------------------------
    score = 0.0
    if ctx.country and ctx.country not in subject.known_countries:
        score += w.new_country
        reasons.append(Reason("new_country", "Login from new country", w.new_country))

    if (
        ctx.lat is not None and ctx.lon is not None
        and subject.last_login_ts is not None
        and subject.last_login_lat is not None and subject.last_login_lon is not None
    ):
        km, kmh = travel_speed_kmh(
            subject.last_login_lat, subject.last_login_lon, subject.last_login_ts,
            ctx.lat, ctx.lon, ctx.ts,
        )
        if km >= cfg.min_travel_km and kmh > cfg.impossible_travel_kmh:
            score += w.impossible_travel
            speed = "instant" if math.isinf(kmh) else f"{kmh:,.0f} km/h"
            reasons.append(Reason("impossible_travel", f"Impossible travel: {km:,.0f} km in "
                                  f"{abs((ctx.ts - subject.last_login_ts).total_seconds()) / 3600:.1f} h ({speed})",
                                  w.impossible_travel))

    if ctx.device_id and ctx.device_id not in subject.known_devices:
        score += w.new_device
        reasons.append(Reason("new_device", f"Login from new device {ctx.device_id}", w.new_device))

    if _outside_hours(ctx.ts, subject, cfg.off_hours_grace_hours):
        score += w.off_hours
        reasons.append(Reason("off_hours", "Login outside normal working hours", w.off_hours))

    risk_part = subject.risk * w.risk_factor
    if risk_part >= 5:
        score += risk_part
        reasons.append(Reason("user_risk", f"Elevated user risk score {subject.risk:.0f}", round(risk_part, 1)))

    # ---- outcome -----------------------------------------------------------------
    t = cfg.thresholds
    if score >= t.deny:
        decision = LoginDecision.DENY
    elif score >= t.hold:
        decision = LoginDecision.HOLD
    elif score >= t.step_up or subject.step_up_flagged:
        decision = LoginDecision.STEP_UP
        if subject.step_up_flagged and not any(r.code == "step_up_flag" for r in reasons):
            reasons.append(Reason("step_up_flag", "Account flagged for MFA re-verification", 0))
    else:
        decision = LoginDecision.ALLOW
    return LoginAssessment(decision, round(score, 1), reasons)
