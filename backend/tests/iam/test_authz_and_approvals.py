"""RBAC/ABAC, JIT elevation, login approvals with auto-deny, false-positive feedback, policy admin, risk."""
from datetime import datetime, timedelta

import pyotp
import pytest
from sqlalchemy import select, update

from backend.app.application.iam.risk import combine, decay
from backend.app.infrastructure.iam.db_models import (
    AccessEvent, AuthzDecision, FalsePositiveFeedback, OrgUserRole,
)
from backend.tests.iam.conftest import PASSWORD, SERVICE, alert_payload, soc_token

pytestmark = pytest.mark.asyncio


async def check(client, user, action, resource, **ctx):
    r = await client.post("/api/v1/iam/authz/check", headers=SERVICE,
                          json={"user": user, "action": action, "resource": resource, "context": ctx})
    assert r.status_code == 200, r.text
    return r.json()


async def alert(client, user, **kw):
    r = await client.post("/api/v1/soc/ingest/alert", headers=SERVICE, json=alert_payload(user, **kw))
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------------- ABAC / RBAC
async def test_payroll_export_needs_finance_and_low_risk(client):
    assert (await check(client, "ALI0001", "payroll.export", "finance.payroll"))["allow"] is True
    bob = await check(client, "BOB0002", "payroll.export", "finance.payroll")
    assert bob["allow"] is False and "No role grants" in bob["reason"]
    await alert(client, "ALI0001", threat="Other", risk=65, severity="medium")
    high = await check(client, "ALI0001", "payroll.export", "finance.payroll")
    assert high["allow"] is False and "risk" in high["reason"] and high["rule"] == "abac:user.risk"


async def test_abac_department_attribute(client, rt):
    # Give a non-Finance user the role: RBAC passes, the department condition still blocks.
    async with rt.container.write() as s:
        s.add(OrgUserRole(user_id="EVE0005", role="payroll_admin", jit=True, granted_by="lead1",
                          expires_at=datetime.utcnow() + timedelta(hours=1)))
    r = await check(client, "EVE0005", "payroll.export", "finance.payroll")
    assert r["allow"] is False and "Finance department" in r["reason"]


async def test_untrusted_device_blocks_privileged_actions(client, rt):
    ok = await check(client, "CAR0003", "admin.manage_users", "it.domain_controller", device_id="PC-CAR0003")
    assert ok["allow"] is True
    from backend.app.infrastructure.iam.db_models import Device
    async with rt.container.write() as s:
        s.add(Device(device_id="PC-ROGUE", owner_user_id=None, trust="unknown"))
    bad = await check(client, "CAR0003", "admin.manage_users", "it.domain_controller", device_id="PC-ROGUE")
    assert bad["allow"] is False and "trusted device" in bad["reason"]


async def test_every_decision_is_logged_allow_or_deny(client, rt):
    await check(client, "ALI0001", "payroll.export", "finance.payroll")
    await check(client, "BOB0002", "payroll.export", "finance.payroll")
    await check(client, "NOBODY", "file.read", "x")
    await check(client, "BOB0002", "no.such.action", "x")
    async with rt.container.read() as s:
        rows = (await s.execute(select(AuthzDecision).order_by(AuthzDecision.id))).scalars().all()
    assert [r.decision for r in rows] == ["allow", "deny", "deny", "deny"]
    assert all(r.reason for r in rows)


async def test_suspended_accounts_are_denied_everywhere(client):
    lead = await soc_token(client, "lead1")
    await client.post("/api/v1/soc/actions/suspend-account", headers=lead, json={"user_id": "ALI0001"})
    r = await check(client, "ALI0001", "file.read", "shared.intranet")
    assert r["allow"] is False and "suspended" in r["reason"]


# ------------------------------------------------------------------ restrictions
async def test_after_hours_db_playbook_time_denies_then_steps_up_in_hours(client):
    await alert(client, "BOB0002", threat="After-hours database access", severity="medium", risk=30)
    night = await check(client, "BOB0002", "db.query", "it.database", timestamp="2010-08-03T03:00:00")
    assert night["decision"] == "deny" and "outside" in night["reason"]
    day = await check(client, "BOB0002", "db.query", "it.database", timestamp="2010-08-03T10:00:00")
    assert day["decision"] == "step_up"          # monitor playbook: MFA on the next sensitive action


async def test_restrict_tier_blocks_sensitive_resources_but_not_ordinary_ones(client):
    await alert(client, "ALI0001", threat="Other", severity="high", risk=75)
    sens = await check(client, "ALI0001", "payroll.export", "finance.payroll")
    assert sens["allow"] is False
    assert (await check(client, "ALI0001", "file.read", "shared.intranet"))["allow"] is True
    assert (await check(client, "ALI0001", "usb.write", "shared.intranet"))["allow"] is False


async def test_bulk_download_playbook_blocks_download_share_usb(client):
    await alert(client, "EVE0005", threat="Bulk file download before resignation", severity="high", risk=45)
    for act in ("file.download", "file.share", "usb.write"):
        assert (await check(client, "EVE0005", act, "shared.intranet"))["allow"] is False, act
    assert (await check(client, "EVE0005", "file.read", "shared.intranet"))["allow"] is True


# ---------------------------------------------------------------------------- JIT
async def test_jit_elevation_expires_and_escalation_playbook_revokes(client, rt):
    lead = await soc_token(client, "lead1")
    before = await check(client, "EVE0005", "db.query", "it.database")
    assert before["allow"] is False
    r = await client.post("/api/v1/iam/authz/elevate", headers=lead,
                          json={"user": "EVE0005", "role": "db_admin", "minutes": 30, "reason": "incident"})
    assert r.status_code == 200 and r.json()["expires_at"]
    assert (await check(client, "EVE0005", "db.query", "it.database"))["allow"] is True

    # expiry
    async with rt.container.write() as s:
        await s.execute(update(OrgUserRole).where(OrgUserRole.user_id == "EVE0005").values(
            expires_at=datetime.utcnow() - timedelta(minutes=1)))
    assert (await check(client, "EVE0005", "db.query", "it.database"))["allow"] is False
    counts = await rt.sweep_once()
    assert counts["jit_expired"] == 1

    # privilege escalation playbook revokes a live elevation
    await client.post("/api/v1/iam/authz/elevate", headers=lead, json={"user": "EVE0005", "role": "db_admin", "minutes": 30})
    assert (await check(client, "EVE0005", "db.query", "it.database"))["allow"] is True
    await alert(client, "EVE0005", threat="Privilege escalation attempt", severity="high", risk=45)
    assert (await check(client, "EVE0005", "db.query", "it.database"))["allow"] is False


async def test_jit_rules(client):
    lead = await soc_token(client, "lead1")
    assert (await client.post("/api/v1/iam/authz/elevate", headers=lead, json={"user": "EVE0005", "role": "employee"})).status_code == 404
    assert (await client.post("/api/v1/iam/authz/elevate", headers=lead, json={"user": "LED0001", "role": "db_admin"})).status_code == 403
    assert (await client.post("/api/v1/iam/authz/elevate", headers=await soc_token(client, "analyst1"),
                              json={"user": "EVE0005", "role": "db_admin"})).status_code == 403
    capped = await client.post("/api/v1/iam/authz/elevate", headers=lead, json={"user": "EVE0005", "role": "payroll_admin", "minutes": 9999})
    exp = datetime.fromisoformat(capped.json()["expires_at"].rstrip("Z"))
    assert exp - datetime.utcnow() <= timedelta(minutes=61)


# ------------------------------------------------------------ cross-department hold
async def test_cross_department_access_is_held_then_approved_once(client):
    r = await check(client, "EVE0005", "app.open", "finance.payroll", ip="10.1.4.4")
    assert r["decision"] == "hold" and r["approval_id"]
    analyst = await soc_token(client, "analyst1")
    pend = (await client.get("/api/v1/soc/logins/pending", headers=analyst)).json()
    assert pend[0]["activity"] == "app.open" and "outside own department" in pend[0]["reason"]
    assert (await client.post(f"/api/v1/soc/logins/{r['approval_id']}/approve", headers=analyst)).status_code == 200
    ok = await check(client, "EVE0005", "app.open", "finance.payroll", approval_id=r["approval_id"])
    assert ok["allow"] is True
    again = await check(client, "EVE0005", "app.open", "finance.payroll", approval_id=r["approval_id"])
    assert again["decision"] == "hold"           # approvals are single-use


async def test_cross_department_denied_when_risk_is_elevated(client):
    await alert(client, "EVE0005", threat="Other", severity="low", risk=45)
    assert (await check(client, "EVE0005", "app.open", "finance.payroll"))["decision"] == "deny"


# ------------------------------------------------------------- login approvals
async def test_held_login_approve_then_claim(client):
    r = await client.post("/api/v1/iam/auth/login", headers=SERVICE, json={
        "user_id": "BOB0002", "device_id": "PC-NEW", "ip": "203.0.113.9", "timestamp": "2010-08-03T02:00:00"})
    held = r.json()
    assert held["status"] == "pending_approval"
    cl = {"login_id": held["login_id"], "claim_token": held["claim_token"]}
    assert (await client.post("/api/v1/iam/auth/login/claim", json=cl)).json()["status"] == "pending_approval"
    analyst = await soc_token(client, "analyst1")
    ev = await client.post(f"/api/v1/soc/logins/{held['login_id']}/approve", headers=analyst)
    assert ev.json()["decision"] == "approved"
    got = (await client.post("/api/v1/iam/auth/login/claim", json=cl)).json()
    assert got["status"] == "authenticated" and got["access_token"]
    assert (await client.post("/api/v1/iam/auth/login/claim", json=cl)).status_code == 409       # single use
    assert (await client.post("/api/v1/iam/auth/login/claim", json={**cl, "claim_token": "wrong"})).status_code == 403
    assert (await client.post(f"/api/v1/soc/logins/{held['login_id']}/deny", headers=analyst)).status_code == 409


async def test_held_login_deny(client):
    held = (await client.post("/api/v1/iam/auth/login", headers=SERVICE, json={
        "user_id": "BOB0002", "device_id": "PC-NEW", "ip": "203.0.113.9", "timestamp": "2010-08-03T02:00:00"})).json()
    analyst = await soc_token(client, "analyst1")
    await client.post(f"/api/v1/soc/logins/{held['login_id']}/deny", headers=analyst)
    out = (await client.post("/api/v1/iam/auth/login/claim", json={"login_id": held["login_id"], "claim_token": held["claim_token"]})).json()
    assert out["status"] == "denied"


async def test_unresolved_held_login_is_auto_denied_after_timeout(client, rt):
    held = (await client.post("/api/v1/iam/auth/login", headers=SERVICE, json={
        "user_id": "BOB0002", "device_id": "PC-NEW", "ip": "203.0.113.9", "timestamp": "2010-08-03T02:00:00"})).json()
    async with rt.container.read() as s:
        ev = await s.get(AccessEvent, held["login_id"])
        assert ev.expires_at - datetime.utcnow() <= timedelta(seconds=rt.container.settings.LOGIN_APPROVAL_TTL_SECONDS)
        assert ev.expires_at - datetime.utcnow() > timedelta(minutes=9)       # the 10-minute window
    assert (await rt.sweep_once())["logins_expired"] == 0                       # not due yet
    async with rt.container.write() as s:
        await s.execute(update(AccessEvent).where(AccessEvent.id == held["login_id"]).values(
            expires_at=datetime.utcnow() - timedelta(seconds=1)))
    from backend.app.infrastructure.redis.stores import PendingQueue
    await rt.container.pending.add(held["login_id"], (datetime.utcnow() - timedelta(seconds=1)).timestamp() , 5)
    assert (await rt.sweep_once())["logins_expired"] == 1
    analyst = await soc_token(client, "analyst1")
    assert (await client.post(f"/api/v1/soc/logins/{held['login_id']}/approve", headers=analyst)).status_code == 409
    out = (await client.post("/api/v1/iam/auth/login/claim", json={"login_id": held["login_id"], "claim_token": held["claim_token"]})).json()
    assert out["status"] == "denied"
    lead = await soc_token(client, "lead1")
    ev = (await client.get("/api/v1/soc/audit?event_type=auth.approval_expired", headers=lead)).json()
    assert ev and ev[0]["rule"] == "auto_deny_timeout"


async def test_disabled_agent_playbook_holds_logins_from_that_device(client):
    await alert(client, "BOB0002", threat="Disabled endpoint agent", severity="medium", risk=35)
    now = datetime.utcnow().replace(hour=10, minute=0, second=0, microsecond=0)
    while now.weekday() > 4:
        now -= timedelta(days=1)
    r = await client.post("/api/v1/iam/auth/login", headers=SERVICE, json={
        "user_id": "BOB0002", "device_id": "PC-BOB0002", "ip": "10.1.5.5", "timestamp": now.isoformat()})
    assert r.json()["status"] == "pending_approval"
    assert r.json()["reasons"][0]["code"] == "device_hold"


# ------------------------------------------------------ false positives & feedback
async def test_false_positive_stores_labelled_feedback_and_rolls_back_automatic_actions(client, rt):
    out = await alert(client, "EVE0005", threat="Unusual data upload to personal cloud", severity="high", risk=60,
                      features={"bytes_out": 1800000000, "if_score": 0.91})
    aid = out["alert"]["id"]
    assert (await check(client, "EVE0005", "cloud.upload", "shared.intranet"))["allow"] is False
    analyst = await soc_token(client, "analyst1")
    r = await client.post("/api/v1/soc/actions/mark-false-positive", headers=analyst, json={"alert_id": aid, "note": "backup job"})
    assert r.status_code == 200 and r.json()["alert"]["status"] == "dismissed"
    assert r.json()["undone_actions"]
    assert (await check(client, "EVE0005", "cloud.upload", "shared.intranet"))["allow"] is True
    async with rt.container.read() as s:
        fb = (await s.execute(select(FalsePositiveFeedback))).scalars().all()
    assert len(fb) == 1
    f = fb[0]
    assert f.label == "false_positive" and f.analyst == "analyst1" and f.note == "backup job"
    assert f.features["model_features"] == {"bytes_out": 1800000000, "if_score": 0.91}
    assert f.features["alert"]["threat_type"] == "Unusual data upload to personal cloud"
    assert f.features["risk_after"] < f.features["risk_before"]
    again = await client.post("/api/v1/soc/actions/mark-false-positive", headers=analyst, json={"alert_id": aid})
    assert again.status_code == 409
    lead = await soc_token(client, "lead1")
    exported = (await client.get("/api/v1/soc/feedback", headers=lead)).json()
    assert exported[0]["alert_id"] == aid


# ----------------------------------------------------------------------- policy admin
async def test_admin_can_change_policy_and_it_takes_effect(client, rt):
    admin = await soc_token(client, "admin1")
    text = (await client.get("/api/v1/soc/policy", headers=admin)).json()["yaml"]
    assert (await client.put("/api/v1/soc/policy", headers=await soc_token(client, "lead1"), json={"yaml": text})).status_code == 403
    bad = await client.put("/api/v1/soc/policy", headers=admin, json={"yaml": "tiers: []\nversion: 1\n"})
    assert bad.status_code == 422
    assert rt.container.policy_engine.tier_for(50).name == "monitor"            # old policy still active
    new = text.replace("min_risk: 40\n    max_risk: 70", "min_risk: 40\n    max_risk: 50").replace(
        "min_risk: 70\n    max_risk: 85", "min_risk: 50\n    max_risk: 85")
    assert (await client.put("/api/v1/soc/policy", headers=admin, json={"yaml": new})).status_code == 200
    assert rt.container.policy_engine.tier_for(50).name == "restrict"
    lead = await soc_token(client, "lead1")
    ev = (await client.get("/api/v1/soc/audit?event_type=policy.updated", headers=lead)).json()
    assert ev and ev[0]["actor"] == "admin1"


# ------------------------------------------------------------------------------ risk
def test_risk_decay_halves_every_half_life():
    assert decay(80, 24 * 3600, 24) == pytest.approx(40)
    assert decay(80, 48 * 3600, 24) == pytest.approx(20)
    assert decay(80, -100, 24) == 80


def test_risk_combine_adds_but_caps():
    assert combine(0, 60, 0.25) == 60
    assert combine(60, 40, 0.25) == pytest.approx(70)
    assert combine(40, 60, 0.25) == pytest.approx(70)
    assert combine(95, 90, 0.25) == 100


async def test_risk_accumulates_and_decays_through_the_scorer(rt):
    t0 = datetime(2010, 8, 3, 10, 0)
    assert await rt.container.risk.add("BOB0002", 50, t0) == 50
    assert await rt.container.risk.add("BOB0002", 50, t0) == pytest.approx(62.5)
    assert await rt.container.risk.current("BOB0002", t0 + timedelta(hours=24)) == pytest.approx(31.25)


async def test_alerts_raise_rolling_risk_that_login_checks_use(client):
    for _ in range(3):
        await alert(client, "BOB0002", threat="Other", severity="medium", risk=55)
    r = await client.post("/api/v1/iam/auth/login", json={"user_id": "BOB0002", "password": PASSWORD,
                                                         "device_id": "PC-BOB0002", "ip": "10.1.5.5"})
    assert any(x["code"] == "user_risk" for x in r.json()["reasons"])
