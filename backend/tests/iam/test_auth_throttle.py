"""Attempt limits on employee sign-in, MFA codes and SOC sign-in (Phase A, audit finding S1)."""
from datetime import datetime, timedelta, timezone

import pyotp
import pytest

from backend.app.application.iam.iam_auth import derive_totp_secret
from backend.app.config import settings as base_settings
from backend.tests.iam.conftest import PASSWORD, SERVICE

MAX = base_settings.AUTH_MAX_FAILURES


async def _login(client, user, password, **extra):
    body = {"user_id": user, "password": password, "device_id": f"PC-{user}", "ip": ""}
    body.update(extra)
    # a timestamp override is only accepted from the service caller (simulated apps / replay)
    return await client.post("/api/v1/iam/auth/login", json=body, headers=SERVICE if "timestamp" in extra else None)


@pytest.mark.asyncio
async def test_employee_login_is_refused_after_repeated_failures_even_with_the_right_password(client):
    codes = [(await _login(client, "BOB0002", f"wrong-{i}")).status_code for i in range(MAX)]
    assert codes == [401] * MAX
    blocked = await _login(client, "BOB0002", PASSWORD)
    assert blocked.status_code == 429
    assert "Too many failed attempts" in blocked.json()["detail"]


@pytest.mark.asyncio
async def test_successful_login_resets_the_counter(client):
    for i in range(MAX - 1):
        assert (await _login(client, "EVE0005", f"wrong-{i}")).status_code == 401
    assert (await _login(client, "EVE0005", PASSWORD)).status_code == 200
    # the counter starts again from zero
    for i in range(MAX - 1):
        assert (await _login(client, "EVE0005", f"wrong-again-{i}")).status_code == 401
    assert (await _login(client, "EVE0005", PASSWORD)).status_code == 200


@pytest.mark.asyncio
async def test_throttle_is_per_account(client):
    for i in range(MAX):
        await _login(client, "BOB0002", f"wrong-{i}")
    assert (await _login(client, "FRA0006", PASSWORD)).status_code == 200


@pytest.mark.asyncio
async def test_trusted_service_login_is_not_throttled(client):
    for i in range(MAX):
        await _login(client, "BOB0002", f"wrong-{i}")
    r = await client.post("/api/v1/iam/auth/login", headers=SERVICE,
                          json={"user_id": "BOB0002", "device_id": "PC-BOB0002", "ip": ""})
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_mfa_codes_cannot_be_guessed_repeatedly(client):
    # an unknown device + new country forces a step-up challenge
    # Fixed working-hours time (latest Wednesday 18:00 UTC = 10:00 in Seattle) so the off-hours signal does not
    # push the login past step-up into "hold" when the suite runs in the evening.
    now = datetime.now(timezone.utc)
    wed = (now - timedelta(days=(now.weekday() - 2) % 7)).replace(hour=18, minute=0, second=0, microsecond=0)
    if wed > now:
        wed -= timedelta(days=7)
    first = await _login(client, "ALI0001", PASSWORD, device_id="PC-UNKNOWN", ip="203.0.113.10",
                         country="Nigeria", city="Lagos", lat=6.5244, lon=3.3792, timestamp=wed.isoformat())
    assert first.status_code == 200 and first.json()["status"] == "mfa_required", first.text
    login_id = first.json()["login_id"]
    secret = derive_totp_secret(base_settings.SECRET_KEY, "ALI0001")
    good = pyotp.TOTP(secret).now()
    bad = "000000" if good != "000000" else "111111"
    codes = [(await client.post("/api/v1/iam/auth/mfa/verify", json={"login_id": login_id, "code": bad})).status_code
             for _ in range(MAX)]
    assert codes == [401] * MAX
    r = await client.post("/api/v1/iam/auth/mfa/verify", json={"login_id": login_id, "code": good})
    assert r.status_code == 429


@pytest.mark.asyncio
async def test_soc_login_is_throttled(client):
    for i in range(MAX):
        r = await client.post("/api/v1/soc/auth/login", json={"username": "analyst2", "password": f"wrong-{i}"})
        assert r.status_code == 401
    r = await client.post("/api/v1/soc/auth/login", json={"username": "analyst2", "password": PASSWORD})
    assert r.status_code == 429
    # other operators are unaffected
    assert (await client.post("/api/v1/soc/auth/login", json={"username": "lead2", "password": PASSWORD})).status_code == 200


@pytest.mark.asyncio
async def test_throttled_attempts_are_audited(client, rt):
    for i in range(MAX + 1):
        await _login(client, "BOB0002", f"wrong-{i}")
    from sqlalchemy import select
    from backend.app.infrastructure.iam.db_models import AuditLogEntry
    async with rt.container.read() as s:
        events = (await s.execute(select(AuditLogEntry.event_type).where(AuditLogEntry.subject == "BOB0002"))).scalars().all()
    assert events.count("auth.login_failed") == MAX
    assert "auth.throttled" in events
