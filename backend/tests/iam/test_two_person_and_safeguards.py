"""Two-person rule, self-action block, role gates, rate limiting."""
import pytest
from sqlalchemy import select

from backend.app.infrastructure.iam.db_models import EnforcementAction
from backend.tests.iam.conftest import SERVICE, alert_payload, soc_token

pytestmark = pytest.mark.asyncio


async def ingest(client, user, **kw):
    r = await client.post("/api/v1/soc/ingest/alert", headers=SERVICE, json=alert_payload(user, **kw))
    assert r.status_code == 200, r.text
    return r.json()


# ------------------------------------------------------------ two-person rule
async def test_privileged_account_manual_action_needs_a_second_person(client):
    a1, a2 = await soc_token(client, "analyst1"), await soc_token(client, "analyst2")
    r = await client.post("/api/v1/soc/actions/terminate-session", headers=a1, json={"user_id": "DAN0004"})
    body = r.json()
    assert body["staged"] is True and body["action"]["status"] == "pending"
    assert body["action"]["requires_approvals"] == 2
    aid = body["action"]["id"]
    # the requester's own sign-off is already counted; approving again is refused
    again = await client.post(f"/api/v1/soc/actions/{aid}/approve", headers=a1)
    assert again.status_code == 409
    second = await client.post(f"/api/v1/soc/actions/{aid}/approve", headers=a2)
    assert second.status_code == 200 and second.json()["executed"] is True


async def test_privileged_account_automatic_action_needs_two_humans(client):
    out = await ingest(client, "CAR0003", risk=90, threat="Something else")
    pending = [a for a in out["actions"] if a["status"] == "pending"]
    assert {a["type"] for a in pending} >= {"terminate_sessions", "force_mfa"}
    assert all(a["requires_approvals"] == 2 for a in pending)
    assert not [a for a in out["actions"] if a["status"] == "executed" and a["type"] in ("terminate_sessions", "force_mfa")]
    aid = [a for a in pending if a["type"] == "terminate_sessions"][0]["id"]
    a1, a2 = await soc_token(client, "analyst1"), await soc_token(client, "analyst2")
    first = await client.post(f"/api/v1/soc/actions/{aid}/approve", headers=a1)
    assert first.status_code == 200 and first.json()["executed"] is False
    assert (await client.post(f"/api/v1/soc/actions/{aid}/approve", headers=a1)).status_code == 409
    second = await client.post(f"/api/v1/soc/actions/{aid}/approve", headers=a2)
    assert second.json()["executed"] is True


async def test_monitoring_a_privileged_account_does_not_need_two_people(client):
    out = await ingest(client, "CAR0003", risk=55, threat="Something else")
    assert [a["status"] for a in out["actions"] if a["type"] == "monitor"] == ["executed"]


async def test_reject_discards_a_staged_action(client, rt):
    a1 = await soc_token(client, "analyst1")
    aid = (await client.post("/api/v1/soc/actions/force-mfa", headers=a1, json={"user_id": "DAN0004"})).json()["action"]["id"]
    rej = await client.post(f"/api/v1/soc/actions/{aid}/reject", headers=await soc_token(client, "analyst2"))
    assert rej.json()["action"]["status"] == "rejected"
    assert (await client.post(f"/api/v1/soc/actions/{aid}/approve", headers=await soc_token(client, "analyst2"))).status_code == 409


# ------------------------------------------------------------ no self-action
async def test_analyst_cannot_act_on_their_own_account(client):
    a1 = await soc_token(client, "analyst1")                       # analyst1 is employee ANL0001
    for path in ("terminate-session", "suspend-account", "force-mfa"):
        r = await client.post(f"/api/v1/soc/actions/{path}", headers=a1, json={"user_id": "ANL0001"})
        assert r.status_code == 403, path
        assert "own account" in r.json()["detail"]
    # another analyst can
    ok = await client.post("/api/v1/soc/actions/force-mfa", headers=await soc_token(client, "analyst2"), json={"user_id": "ANL0001"})
    assert ok.status_code == 200


async def test_lead_cannot_approve_or_undo_actions_on_themselves(client):
    await ingest(client, "LED0001", risk=97, severity="critical", threat="Something else")
    lead1 = await soc_token(client, "lead1")                      # lead1 is employee LED0001
    pending = (await client.get("/api/v1/soc/actions/pending", headers=lead1)).json()
    suspend = [p for p in pending if p["type"] == "suspend_account"][0]
    assert (await client.post(f"/api/v1/soc/actions/{suspend['id']}/approve", headers=lead1)).status_code == 403
    assert (await client.post(f"/api/v1/soc/actions/{suspend['id']}/approve", headers=await soc_token(client, "lead2"))).status_code == 200


async def test_analyst_cannot_mark_their_own_alert_false_positive(client):
    out = await ingest(client, "ANL0001", risk=30, threat="Something else")
    r = await client.post("/api/v1/soc/actions/mark-false-positive", headers=await soc_token(client, "analyst1"),
                          json={"alert_id": out["alert"]["id"]})
    assert r.status_code == 403


async def test_analyst_cannot_approve_login_of_themselves(client):
    r = await client.post("/api/v1/iam/auth/login", headers=SERVICE, json={
        "user_id": "ANL0001", "device_id": "PC-NEW", "ip": "203.0.113.9", "timestamp": "2010-08-03T02:00:00"})
    login_id = r.json()["login_id"]
    assert r.json()["status"] == "pending_approval"
    assert (await client.post(f"/api/v1/soc/logins/{login_id}/approve", headers=await soc_token(client, "analyst1"))).status_code == 403


# ------------------------------------------------------------------- role gates
async def test_analyst_requests_on_critical_alert_are_staged_for_a_lead(client):
    out = await ingest(client, "BOB0002", risk=30, severity="critical", threat="Something else")
    a1 = await soc_token(client, "analyst1")
    r = await client.post("/api/v1/soc/actions/terminate-session", headers=a1, json={"alert_id": out["alert"]["id"]})
    assert r.json()["staged"] is True and r.json()["action"]["required_role"] == "soc_lead"
    lead = await soc_token(client, "lead1")
    direct = await client.post("/api/v1/soc/actions/block-device", headers=lead, json={"alert_id": out["alert"]["id"]})
    assert direct.json()["staged"] is False


async def test_endpoints_require_login_and_role(client):
    assert (await client.get("/api/v1/soc/alerts")).status_code == 401
    assert (await client.get("/api/alerts")).status_code == 401
    assert (await client.get("/api/v1/soc/audit", headers=await soc_token(client, "analyst1"))).status_code == 403
    assert (await client.post("/api/v1/soc/ingest/alert", json=alert_payload("BOB0002"))).status_code == 401
    assert (await client.post("/api/v1/iam/authz/check", json={"user": "BOB0002", "action": "file.read", "resource": "x"})).status_code == 401


# ----------------------------------------------------------------- rate limiting
async def test_mass_misfire_is_rate_limited_into_the_approval_queue(client, rt):
    rt.container.policies.response.safeguards.rate_limit.max_auto_disruptive = 2
    users = ["ALI0001", "BOB0002", "EVE0005", "FRA0006"]
    executed, staged = [], []
    for u in users:
        out = await ingest(client, u, risk=90, threat="Something else")
        for a in out["actions"]:
            if a["type"] == "terminate_sessions":
                (executed if a["status"] == "executed" else staged).append(a)
    assert len(executed) == 2 and len(staged) == 2
    assert all("rate limit" in a["reason"] for a in staged)
    lead = await soc_token(client, "lead1")
    events = (await client.get("/api/v1/soc/audit?event_type=safeguard.rate_limited", headers=lead)).json()
    assert len(events) == 2


async def test_duplicate_alerts_do_not_stack_duplicate_actions(client, rt):
    for _ in range(3):
        await ingest(client, "BOB0002", risk=80, threat="Disabled endpoint agent")
    async with rt.container.read() as s:
        rows = (await s.execute(select(EnforcementAction).where(EnforcementAction.action_type == "block_device"))).scalars().all()
    assert len(rows) == 1


async def test_ingest_is_idempotent_on_alert_id(client):
    first = await ingest(client, "BOB0002", risk=50, alert_id="model-123")
    second = await ingest(client, "BOB0002", risk=50, alert_id="model-123")
    assert second["duplicate"] is True and second["alert"]["id"] == first["alert"]["id"]


async def test_repeated_failed_access_locks_after_n_more(client):
    ids = []
    for i in range(4):
        out = await ingest(client, "EVE0005", risk=20, severity="low", threat="Repeated failed access to restricted share")
        ids.append([a["type"] for a in out["actions"]])
    assert all("lock_account" not in t for t in ids[:3])
    assert "lock_account" in ids[3]
    r = await client.post("/api/v1/iam/auth/login", json={"user_id": "EVE0005", "password": "Pass-word-1!",
                                                         "device_id": "PC-EVE0005", "ip": "10.1.5.5"})
    assert r.status_code == 403


# ------------------------------------------------------------- one-click demo sign-in
async def test_demo_login_is_off_by_default(client):
    assert (await client.get("/api/v1/soc/auth/config")).json() == {"demo_login": False, "roles": []}
    assert (await client.post("/api/v1/soc/auth/demo-login", json={"role": "soc_lead"})).status_code == 404


async def test_demo_login_when_enabled_gives_each_role_and_is_audited(client, rt):
    rt.container.settings.SOC_DEMO_AUTOLOGIN = True
    assert (await client.get("/api/v1/soc/auth/config")).json()["demo_login"] is True
    for role, expected in (("soc_analyst", 1), ("soc_lead", 2), ("admin", 3)):
        r = await client.post("/api/v1/soc/auth/demo-login", json={"role": role})
        assert r.status_code == 200 and r.json()["operator"]["role"] == role
        me = await client.get("/api/v1/soc/auth/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"})
        assert me.status_code == 200 and me.json()["role"] == role
    assert (await client.post("/api/v1/soc/auth/demo-login", json={"role": "root"})).status_code == 401
    lead = (await client.post("/api/v1/soc/auth/demo-login", json={"role": "soc_lead"})).json()
    events = (await client.get("/api/v1/soc/audit?event_type=soc.demo_login",
                               headers={"Authorization": f"Bearer {lead['access_token']}"})).json()
    assert len(events) == 4
