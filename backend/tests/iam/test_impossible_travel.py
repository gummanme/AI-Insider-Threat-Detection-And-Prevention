"""Impossible travel, new country/device, and the login decision matrix."""
from datetime import datetime, timedelta

import pytest

from backend.app.application.iam.login_risk import (
    LoginContext, LoginSubject, assess_login, haversine_km, travel_speed_kmh,
)
from backend.app.domain.iam.enums import LoginDecision as D
from backend.app.domain.iam.policy import LoginConfig
from backend.app.infrastructure.iam import geo
from backend.tests.iam.conftest import SERVICE, soc_token

CFG = LoginConfig()
SEA = geo.OFFICES["Seattle"]
LAGOS = geo.REMOTE["Lagos"]
T0 = datetime(2010, 8, 3, 10, 0)     # a Tuesday, mid-morning


def subject(**kw):
    base = dict(known_devices=["PC-1"], known_countries=["US"], last_login_ts=T0, last_login_lat=SEA.lat,
                last_login_lon=SEA.lon)
    base.update(kw)
    return LoginSubject(**base)


def ctx(point, minutes, device="PC-1"):
    return LoginContext("U1", T0 + timedelta(minutes=minutes), "1.2.3.4", point.country, point.city,
                        point.lat, point.lon, device)


def test_haversine_known_distance():
    assert haversine_km(SEA.lat, SEA.lon, LAGOS.lat, LAGOS.lon) == pytest.approx(12_300, rel=0.03)
    assert haversine_km(SEA.lat, SEA.lon, SEA.lat, SEA.lon) == 0


def test_speed_calculation():
    km, kmh = travel_speed_kmh(SEA.lat, SEA.lon, T0, LAGOS.lat, LAGOS.lon, T0 + timedelta(hours=2))
    assert kmh == pytest.approx(km / 2)


def test_seattle_to_lagos_in_30_minutes_is_impossible_travel():
    a = assess_login(ctx(LAGOS, 30), subject(), CFG)
    codes = {r.code for r in a.reasons}
    assert "impossible_travel" in codes and "new_country" in codes
    assert a.decision == D.HOLD            # 95 points: held for an analyst, not denied


def test_same_trip_over_a_day_is_plausible():
    a = assess_login(ctx(LAGOS, 24 * 60), subject(), CFG)
    codes = {r.code for r in a.reasons}
    assert "impossible_travel" not in codes and "new_country" in codes
    assert a.decision == D.STEP_UP


def test_short_hops_are_ignored():
    austin = geo.OFFICES["Austin"]       # ~2,800 km but 6 h => 470 km/h, plausible by plane
    assert "impossible_travel" not in {r.code for r in assess_login(ctx(austin, 360), subject(), CFG).reasons}
    nearby = geo.GeoPoint("Tacoma", "US", 47.2529, -122.4443)
    assert "impossible_travel" not in {r.code for r in assess_login(ctx(nearby, 1), subject(), CFG).reasons}


def test_clean_login_is_allowed():
    a = assess_login(ctx(SEA, 5), subject(), CFG)
    assert a.decision == D.ALLOW and not a.flagged


def test_new_device_off_hours_and_country_together_hold():
    night = LoginContext("U1", datetime(2010, 8, 3, 2, 0), "", "NG", "Lagos", None, None, "PC-NEW")
    a = assess_login(night, subject(last_login_ts=None, last_login_lat=None, last_login_lon=None), CFG)
    assert {r.code for r in a.reasons} == {"new_country", "new_device", "off_hours"}
    assert a.decision == D.HOLD


def test_all_signals_deny():
    c = LoginContext("U1", datetime(2010, 8, 3, 2, 0), "", LAGOS.country, "Lagos", LAGOS.lat, LAGOS.lon, "PC-NEW")
    s = subject(last_login_ts=datetime(2010, 8, 3, 1, 30))
    assert assess_login(c, s, CFG).decision == D.DENY


def test_weekend_is_outside_working_days():
    sat = LoginContext("U1", datetime(2010, 8, 7, 10, 0), "", "US", "Seattle", SEA.lat, SEA.lon, "PC-1")
    assert "off_hours" in {r.code for r in assess_login(sat, subject(last_login_ts=None), CFG).reasons}


def test_user_risk_raises_the_decision():
    assert assess_login(ctx(SEA, 5), subject(risk=70), CFG).decision == D.STEP_UP     # 35 points
    assert assess_login(ctx(SEA, 5), subject(risk=96), CFG).decision == D.DENY


@pytest.mark.parametrize("state", ["suspended", "terminated"])
def test_blocked_states_are_denied(state):
    assert assess_login(ctx(SEA, 5), subject(account_state=state), CFG).decision == D.DENY


def test_device_hold_beats_device_block():
    assert assess_login(ctx(SEA, 5), subject(device_hold=True, device_blocked=True), CFG).decision == D.HOLD
    assert assess_login(ctx(SEA, 5), subject(device_blocked=True), CFG).decision == D.DENY


# ---------------------------------------------------------------- through the API
@pytest.mark.asyncio
async def test_api_impossible_travel_is_held_and_listed(client):
    t = datetime.utcnow().replace(hour=10, minute=0, second=0, microsecond=0)
    while t.weekday() > 4:
        t -= timedelta(days=1)
    first = await client.post("/api/v1/iam/auth/login", headers=SERVICE, json={
        "user_id": "BOB0002", "device_id": "PC-BOB0002", "ip": "10.1.5.5", "timestamp": t.isoformat()})
    assert first.status_code == 200 and first.json()["status"] == "authenticated"
    second = await client.post("/api/v1/iam/auth/login", headers=SERVICE, json={
        "user_id": "BOB0002", "device_id": "PC-BOB0002", "ip": geo.remote_ip("Lagos", "x"),
        "timestamp": (t + timedelta(minutes=30)).isoformat()})
    assert second.status_code == 200
    body = second.json()
    assert body["status"] == "pending_approval" and "claim_token" in body
    assert any(r["code"] == "impossible_travel" for r in body["reasons"])
    h = await soc_token(client, "analyst1")
    pending = (await client.get("/api/v1/soc/logins/pending", headers=h)).json()
    assert [p["id"] for p in pending] == [body["login_id"]]
    assert "Impossible travel" in pending[0]["reason"]
