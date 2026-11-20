"""Session revocation, MFA re-verification, undo for every reversible action."""
import pyotp
import pytest

from backend.app.application.iam.iam_auth import derive_totp_secret
from backend.app.config import settings
from backend.tests.iam.conftest import PASSWORD, SERVICE, alert_payload, soc_token

pytestmark = pytest.mark.asyncio


async def employee_login(client, uid="BOB0002", **extra):
    body = {"user_id": uid, "password": PASSWORD, "device_id": f"PC-{uid}", "ip": "10.1.5.5"}
    body.update(extra)
    r = await client.post("/api/v1/iam/auth/login", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def bearer(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


async def new_alert(client, user="BOB0002", **kw):
    r = await client.post("/api/v1/soc/ingest/alert", headers=SERVICE, json=alert_payload(user, **kw))
    assert r.status_code == 200, r.text
    return r.json()


# ------------------------------------------------------------ session revocation
async def test_login_issues_working_tokens(client):
    t = await employee_login(client)
    assert t["status"] == "authenticated" and t["token_type"] == "bearer"
    me = await client.get("/api/v1/iam/auth/me", headers=bearer(t))
    assert me.status_code == 200 and me.json()["user_id"] == "BOB0002"


async def test_wrong_password_is_rejected_and_audited(client):
    r = await client.post("/api/v1/iam/auth/login", json={"user_id": "BOB0002", "password": "nope"})
    assert r.status_code == 401
    lead = await soc_token(client, "lead1")
    events = (await client.get("/api/v1/soc/audit?event_type=auth.login_failed", headers=lead)).json()
    assert len(events) == 1


async def test_terminate_session_revokes_tokens_instantly(client, rt):
    t = await employee_login(client)
    analyst = await soc_token(client, "analyst1")
    r = await client.post("/api/v1/soc/actions/terminate-session", headers=analyst, json={"user_id": "BOB0002"})
    assert r.status_code == 200 and r.json()["action"]["status"] == "executed"
    assert r.json()["action"]["result"]["sessions_terminated"] == 1
    # the JWT itself is still cryptographically valid and unexpired, but the session is gone
    assert (await client.get("/api/v1/iam/auth/me", headers=bearer(t))).status_code == 401
    assert (await client.post("/api/v1/iam/auth/refresh", json={"refresh_token": t["refresh_token"]})).status_code == 401
    assert await rt.container.sessions.list_for_user("BOB0002") == []


async def test_undo_of_terminate_restores_the_session(client):
    t = await employee_login(client)
    analyst = await soc_token(client, "analyst1")
    act = (await client.post("/api/v1/soc/actions/terminate-session", headers=analyst, json={"user_id": "BOB0002"})).json()["action"]
    assert (await client.get("/api/v1/iam/auth/me", headers=bearer(t))).status_code == 401
    undo = await client.post(f"/api/v1/soc/actions/{act['id']}/undo", headers=analyst)
    assert undo.status_code == 200 and undo.json()["action"]["status"] == "undone"
    assert (await client.get("/api/v1/iam/auth/me", headers=bearer(t))).status_code == 200


async def test_terminate_affects_all_sessions_and_only_that_user(client):
    a1, a2 = await employee_login(client), await employee_login(client)
    other = await employee_login(client, "EVE0005")
    analyst = await soc_token(client, "analyst1")
    await client.post("/api/v1/soc/actions/terminate-session", headers=analyst, json={"user_id": "BOB0002"})
    for tok in (a1, a2):
        assert (await client.get("/api/v1/iam/auth/me", headers=bearer(tok))).status_code == 401
    assert (await client.get("/api/v1/iam/auth/me", headers=bearer(other))).status_code == 200


async def test_logout_revokes_only_that_session(client):
    a1, a2 = await employee_login(client), await employee_login(client)
    await client.post("/api/v1/iam/auth/logout", headers=bearer(a1))
    assert (await client.get("/api/v1/iam/auth/me", headers=bearer(a1))).status_code == 401
    assert (await client.get("/api/v1/iam/auth/me", headers=bearer(a2))).status_code == 200


async def test_refresh_rotates_and_old_refresh_token_dies(client):
    t = await employee_login(client)
    new = await client.post("/api/v1/iam/auth/refresh", json={"refresh_token": t["refresh_token"]})
    assert new.status_code == 200
    assert (await client.post("/api/v1/iam/auth/refresh", json={"refresh_token": t["refresh_token"]})).status_code == 401
    assert (await client.post("/api/v1/iam/auth/refresh", json={"refresh_token": new.json()["refresh_token"]})).status_code == 200


async def test_suspended_account_cannot_use_login_or_existing_tokens(client):
    t = await employee_login(client)
    lead = await soc_token(client, "lead1")
    r = await client.post("/api/v1/soc/actions/suspend-account", headers=lead, json={"user_id": "BOB0002"})
    assert r.json()["action"]["status"] == "executed"
    assert (await client.get("/api/v1/iam/auth/me", headers=bearer(t))).status_code == 401
    denied = await client.post("/api/v1/iam/auth/login", json={"user_id": "BOB0002", "password": PASSWORD,
                                                               "device_id": "PC-BOB0002", "ip": "10.1.5.5"})
    assert denied.status_code == 403 and denied.json()["detail"]["status"] == "denied"


# ------------------------------------------------------------------ force MFA
def code_for(uid):
    return pyotp.TOTP(derive_totp_secret(settings.SECRET_KEY, uid)).now()


async def test_force_mfa_clears_flag_on_all_sessions_then_reverify_restores(client, rt):
    t = await employee_login(client, totp_code=None)
    sid = t["session_id"]
    await rt.container.sessions.set_field(sid, "mfa", "1")            # pretend it had verified MFA before
    analyst = await soc_token(client, "analyst1")
    act = (await client.post("/api/v1/soc/actions/force-mfa", headers=analyst, json={"user_id": "BOB0002"})).json()["action"]
    assert (await rt.container.sessions.get(sid))["mfa"] == "0"
    me = (await client.get("/api/v1/iam/users/BOB0002", headers=analyst)).json()
    assert me["account_state"] == "step_up_required"
    # sensitive action now needs a step-up
    chk = await client.post("/api/v1/iam/authz/check", headers=SERVICE, json={
        "user": "BOB0002", "action": "db.query", "resource": "it.database", "context": {"session_id": sid}})
    assert chk.json()["decision"] == "step_up" and chk.json()["challenge"] == "mfa"
    bad = await client.post("/api/v1/iam/auth/mfa/step-up", json={"access_token": t["access_token"], "code": "000000"})
    assert bad.status_code == 401
    ok = await client.post("/api/v1/iam/auth/mfa/step-up", json={"access_token": t["access_token"], "code": code_for("BOB0002")})
    assert ok.status_code == 200 and ok.json()["mfa_verified"]
    chk2 = await client.post("/api/v1/iam/authz/check", headers=SERVICE, json={
        "user": "BOB0002", "action": "db.query", "resource": "it.database", "context": {"session_id": sid}})
    assert chk2.json()["decision"] == "allow"
    assert act["status"] == "executed"


async def test_login_after_force_mfa_requires_totp(client):
    analyst = await soc_token(client, "analyst1")
    await client.post("/api/v1/soc/actions/force-mfa", headers=analyst, json={"user_id": "EVE0005"})
    r = await client.post("/api/v1/iam/auth/login", json={"user_id": "EVE0005", "password": PASSWORD,
                                                         "device_id": "PC-EVE0005", "ip": "10.1.5.5"})
    assert r.status_code == 200 and r.json()["status"] == "mfa_required"
    verified = await client.post("/api/v1/iam/auth/mfa/verify", json={"login_id": r.json()["login_id"], "code": code_for("EVE0005")})
    assert verified.status_code == 200 and verified.json()["mfa_verified"] is True
    state = (await client.get("/api/v1/iam/users/EVE0005", headers=analyst)).json()["account_state"]
    assert state == "active"


# ------------------------------------------------------------------------- undo
async def test_undo_suspend_restores_account_and_sessions(client, rt):
    t = await employee_login(client)
    lead = await soc_token(client, "lead1")
    act = (await client.post("/api/v1/soc/actions/suspend-account", headers=lead, json={"user_id": "BOB0002"})).json()["action"]
    assert act["status"] == "executed"
    assert (await client.get("/api/v1/iam/users/BOB0002", headers=lead)).json()["account_state"] == "suspended"
    undo = await client.post(f"/api/v1/soc/actions/{act['id']}/undo", headers=lead)
    assert undo.status_code == 200
    assert (await client.get("/api/v1/iam/users/BOB0002", headers=lead)).json()["account_state"] == "active"
    assert (await client.get("/api/v1/iam/auth/me", headers=bearer(t))).status_code == 200


async def test_analyst_cannot_undo_a_suspension_lead_can(client):
    lead = await soc_token(client, "lead1")
    act = (await client.post("/api/v1/soc/actions/suspend-account", headers=lead, json={"user_id": "EVE0005"})).json()["action"]
    analyst = await soc_token(client, "analyst1")
    assert (await client.post(f"/api/v1/soc/actions/{act['id']}/undo", headers=analyst)).status_code == 403
    assert (await client.post(f"/api/v1/soc/actions/{act['id']}/undo", headers=lead)).status_code == 200


async def test_undo_twice_is_a_conflict_and_pending_cannot_be_undone(client):
    analyst = await soc_token(client, "analyst1")
    act = (await client.post("/api/v1/soc/actions/block-device", headers=analyst,
                             json={"user_id": "EVE0005", "device_id": "PC-EVE0005"})).json()["action"]
    assert (await client.post(f"/api/v1/soc/actions/{act['id']}/undo", headers=analyst)).status_code == 200
    assert (await client.post(f"/api/v1/soc/actions/{act['id']}/undo", headers=analyst)).status_code == 409
    sus = (await client.post("/api/v1/soc/actions/suspend-account", headers=analyst, json={"user_id": "EVE0005"})).json()
    assert sus["staged"] is True        # analysts can only request a suspension
    assert (await client.post(f"/api/v1/soc/actions/{sus['action']['id']}/undo", headers=analyst)).status_code == 409


async def test_block_device_and_undo(client, rt):
    analyst = await soc_token(client, "analyst1")
    act = (await client.post("/api/v1/soc/actions/block-device", headers=analyst,
                             json={"user_id": "EVE0005", "device_id": "PC-EVE0005"})).json()["action"]
    r = await client.post("/api/v1/iam/auth/login", json={"user_id": "EVE0005", "password": PASSWORD,
                                                         "device_id": "PC-EVE0005", "ip": "10.1.5.5"})
    assert r.status_code == 403
    chk = await client.post("/api/v1/iam/authz/check", headers=SERVICE, json={
        "user": "EVE0005", "action": "file.read", "resource": "shared.intranet", "context": {"device_id": "PC-EVE0005"}})
    assert chk.json()["allow"] is False and "blocked device" in chk.json()["reason"]
    await client.post(f"/api/v1/soc/actions/{act['id']}/undo", headers=analyst)
    r2 = await client.post("/api/v1/iam/auth/login", json={"user_id": "EVE0005", "password": PASSWORD,
                                                          "device_id": "PC-EVE0005", "ip": "10.1.5.5"})
    assert r2.status_code == 200


async def test_undo_of_automatic_restrictions_reenables_access(client):
    await new_alert(client, "BOB0002", threat="Unusual data upload to personal cloud", severity="high", risk=50)
    analyst = await soc_token(client, "analyst1")
    block = {"user": "BOB0002", "action": "cloud.upload", "resource": "shared.intranet"}
    assert (await client.post("/api/v1/iam/authz/check", headers=SERVICE, json=block)).json()["allow"] is False
    log = (await client.get("/api/v1/soc/actions/log", headers=analyst)).json()
    cloud = [a for a in log if a["type"] == "block_category"][0]
    assert cloud["automatic"] is True and cloud["rule"].startswith("playbook:")
    await client.post(f"/api/v1/soc/actions/{cloud['id']}/undo", headers=analyst)
    assert (await client.post("/api/v1/iam/authz/check", headers=SERVICE, json=block)).json()["allow"] is True


async def test_actions_taken_kpi_counts_automatic_and_manual(client):
    analyst = await soc_token(client, "analyst1")
    assert (await client.get("/api/v1/soc/stats", headers=analyst)).json()["actions_taken"] == 0
    await new_alert(client, "BOB0002", threat="Disabled endpoint agent", severity="medium", risk=30)       # 2 automatic
    await client.post("/api/v1/soc/actions/terminate-session", headers=analyst, json={"user_id": "EVE0005"})
    s = (await client.get("/api/v1/soc/stats", headers=analyst)).json()
    assert s["actions_taken"] == 3 and s["actions_automatic"] == 2 and s["actions_manual"] == 1
