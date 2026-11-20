"""Risk -> response mapping (pure engine + end-to-end through ingestion)."""
from pathlib import Path

import pytest

from backend.app.application.iam.policy_engine import PolicyEngine
from backend.app.domain.iam.enums import ActionType as A
from backend.app.infrastructure.iam.policy_loader import PolicyStore
from backend.tests.iam.conftest import SERVICE, alert_payload, soc_token

POLICY = Path(__file__).resolve().parents[2] / "app" / "policies" / "response_policy.yaml"


@pytest.fixture
def engine():
    return PolicyEngine(PolicyStore.parse_response(POLICY.read_text(encoding="utf-8")))


def types(planned):
    return {p.type for p in planned}


def ev(engine, risk, severity="high", threat="Something unlisted", repeat=1):
    return engine.evaluate(threat_type=threat, severity=severity, risk=risk, repeat_count=repeat)


@pytest.mark.parametrize("risk,tier", [(0, "log_only"), (39.9, "log_only"), (40, "monitor"), (69.9, "monitor"),
                                       (70, "restrict"), (84.9, "restrict"), (85, "terminate"), (94.9, "terminate"),
                                       (95, "suspend"), (100, "suspend")])
def test_tier_boundaries(engine, risk, tier):
    assert engine.tier_for(risk).name == tier


def test_below_40_logs_only(engine):
    assert ev(engine, 39) == []


def test_monitor_band(engine):
    assert types(ev(engine, 55)) == {A.MONITOR}


def test_restrict_band_blocks_media_and_cloud_and_notifies(engine):
    planned = ev(engine, 75)
    assert {A.RESTRICT_RESOURCES, A.BLOCK_CATEGORY, A.NOTIFY_ANALYST, A.MONITOR} == types(planned)
    cats = {p.params["category"] for p in planned if p.type == A.BLOCK_CATEGORY}
    assert cats == {"removable_media", "cloud_upload"}
    assert A.TERMINATE_SESSIONS not in types(planned)


def test_terminate_band_terminates_and_forces_mfa_automatically(engine):
    planned = ev(engine, 90)
    assert {A.TERMINATE_SESSIONS, A.FORCE_MFA} <= types(planned)
    assert A.SUSPEND_ACCOUNT not in types(planned)
    assert not any(p.confirm for p in planned)


def test_95_suspends_but_only_with_confirmation(engine):
    planned = ev(engine, 96)
    suspend = [p for p in planned if p.type == A.SUSPEND_ACCOUNT]
    assert len(suspend) == 1 and suspend[0].confirm is True


def test_critical_severity_suspends_even_at_low_risk(engine):
    planned = ev(engine, 30, severity="critical")
    assert [p.type for p in planned] == [A.SUSPEND_ACCOUNT]
    assert planned[0].confirm


def test_non_cumulative_policy_gives_exact_band(engine):
    engine.policy.cumulative = False
    assert types(ev(engine, 90)) == {A.TERMINATE_SESSIONS, A.FORCE_MFA}


@pytest.mark.parametrize("threat,expected", [
    ("Bulk file download before resignation", {("block_category", "download"), ("block_category", "share"),
                                               ("block_category", "removable_media")}),
    ("Unusual data upload to personal cloud", {("block_category", "cloud_upload"), ("terminate_sessions", None)}),
    ("Privilege escalation attempt", {("revoke_elevated", None), ("terminate_sessions", None)}),
    ("After-hours database access", {("time_deny", None), ("monitor", None)}),
    ("Repeated failed access to restricted share", {("monitor", None)}),
    ("Disabled endpoint agent", {("block_device", None), ("hold_device_logins", None)}),
])
def test_playbooks(engine, threat, expected):
    planned = engine.evaluate(threat_type=threat, severity="low", risk=10, repeat_count=1)
    got = {(p.type.value, p.params.get("category")) for p in planned}
    assert expected == got


def test_playbook_name_is_case_insensitive(engine):
    assert types(engine.evaluate(threat_type="  DISABLED endpoint AGENT ", severity="low", risk=1)) == {
        A.BLOCK_DEVICE, A.HOLD_DEVICE_LOGINS}


def test_repeated_failures_lock_after_n_more(engine):
    t = "Repeated failed access to restricted share"
    for n in (1, 2, 3):
        assert A.LOCK_ACCOUNT not in types(engine.evaluate(threat_type=t, severity="low", risk=10, repeat_count=n))
    assert A.LOCK_ACCOUNT in types(engine.evaluate(threat_type=t, severity="low", risk=10, repeat_count=4))


def test_invalid_policy_is_rejected():
    with pytest.raises(Exception):
        PolicyStore.parse_response("tiers: []\n")
    with pytest.raises(Exception):
        PolicyStore.parse_response(POLICY.read_text(encoding="utf-8").replace("critical: suspend", "critical: nope"))


# ----------------------------------------------------------------- end to end
pytestmark_async = pytest.mark.asyncio


@pytest.mark.asyncio
async def test_high_risk_alert_never_auto_suspends(client, rt):
    r = await client.post("/api/v1/soc/ingest/alert", headers=SERVICE,
                          json=alert_payload("BOB0002", "Privilege escalation attempt", "critical", 97))
    body = r.json()
    suspend = [a for a in body["actions"] if a["type"] == "suspend_account"][0]
    assert suspend["status"] == "pending" and suspend["expires_at"]
    h = await soc_token(client, "analyst1")
    user = (await client.get("/api/v1/iam/users/BOB0002", headers=h)).json()
    assert user["account_state"] != "suspended"
    pend = (await client.get("/api/v1/soc/actions/pending", headers=h)).json()
    assert [p["type"] for p in pend] == ["suspend_account"]
    # terminate-sessions band actions were applied automatically
    done = {a["type"] for a in body["actions"] if a["status"] == "executed"}
    assert {"terminate_sessions", "force_mfa", "revoke_elevated"} <= done


@pytest.mark.asyncio
async def test_pending_suspension_expires_without_suspending(client, rt):
    await client.post("/api/v1/soc/ingest/alert", headers=SERVICE, json=alert_payload("BOB0002", risk=97, severity="critical"))
    from sqlalchemy import update
    from datetime import datetime, timedelta
    from backend.app.infrastructure.iam.db_models import EnforcementAction, OrgUser
    async with rt.container.write() as s:
        await s.execute(update(EnforcementAction).where(EnforcementAction.status == "pending")
                        .values(expires_at=datetime.utcnow() - timedelta(seconds=1)))
    counts = await rt.sweep_once()
    assert counts["actions_expired"] >= 1
    async with rt.container.read() as s:
        assert (await s.get(OrgUser, "BOB0002")).account_state != "suspended"


@pytest.mark.asyncio
async def test_lead_confirms_suspension(client, rt):
    r = await client.post("/api/v1/soc/ingest/alert", headers=SERVICE, json=alert_payload("BOB0002", risk=97, severity="critical"))
    aid = [a for a in r.json()["actions"] if a["type"] == "suspend_account"][0]["id"]
    analyst = await soc_token(client, "analyst1")
    assert (await client.post(f"/api/v1/soc/actions/{aid}/approve", headers=analyst)).status_code == 403
    lead = await soc_token(client, "lead1")
    ok = await client.post(f"/api/v1/soc/actions/{aid}/approve", headers=lead)
    assert ok.status_code == 200 and ok.json()["executed"] is True
    user = (await client.get("/api/v1/iam/users/BOB0002", headers=lead)).json()
    assert user["account_state"] == "suspended"


# ------------------------------------------------------------------ playbook gating (playbook_min_risk)
def test_playbooks_apply_at_any_risk_by_default(engine):
    assert engine.policy.playbook_min_risk == 0
    planned = ev(engine, 55, severity="medium", threat="Unusual data upload to personal cloud")
    assert A.TERMINATE_SESSIONS in types(planned)          # playbook action on a medium-risk alert


def test_playbook_min_risk_gates_playbooks_below_threshold():
    policy = PolicyStore.parse_response(POLICY.read_text(encoding="utf-8"))
    gated = PolicyEngine(policy.model_copy(update={"playbook_min_risk": 70.0}))
    low = ev(gated, 55, severity="medium", threat="Unusual data upload to personal cloud")
    assert types(low) == {A.MONITOR}                         # tier action only
    high = ev(gated, 75, severity="high", threat="Unusual data upload to personal cloud")
    assert A.TERMINATE_SESSIONS in types(high)               # playbook applies once the user is in the restrict tier


def test_playbook_min_risk_is_validated():
    text = POLICY.read_text(encoding="utf-8") + "\nplaybook_min_risk: 150\n"
    with pytest.raises(Exception):
        PolicyStore.parse_response(text)
