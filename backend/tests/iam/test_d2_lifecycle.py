"""Phase D2 regression tests: expired-lock state restoration, alert<->incident link, incident-resolution propagation.

Invariants checked throughout: no risk-score change, no enforcement-action change, audit chain intact.
"""
from datetime import datetime, timedelta

import pytest
from sqlalchemy import func, select, update

from backend.app.domain.iam.clock import utcnow
from backend.app.domain.iam.entities import Operator
from backend.app.domain.iam.enums import ActionType, SocRole
from backend.app.infrastructure.iam.db_models import (
    AuditLogEntry, EnforcementAction, FalsePositiveFeedback, OrgUser, SocAlert, UserRestriction,
)
from backend.tests.iam.conftest import SERVICE, alert_payload, soc_token

LEAD = Operator(username="lead2", role=SocRole.LEAD, org_user_id=None)


# ------------------------------------------------------------------ helpers
async def lock(rt, user, minutes=30):
    async with rt.container.write() as s:
        return (await rt.enforcement.request(s, LEAD, ActionType.LOCK_ACCOUNT, user, params={"minutes": minutes})).id


async def expire(rt, action_id):
    async with rt.container.write() as s:
        a = await s.get(EnforcementAction, action_id)
        ids = a.previous_state["restriction_ids"]
        await s.execute(update(UserRestriction).where(UserRestriction.id.in_(ids))
                        .values(expires_at=utcnow() - timedelta(seconds=1)))


async def state(rt, user):
    async with rt.container.read() as s:
        return (await s.get(OrgUser, user)).account_state


async def audit_count(rt, event_type):
    async with rt.container.read() as s:
        return (await s.execute(select(func.count()).select_from(AuditLogEntry)
                                .where(AuditLogEntry.event_type == event_type))).scalar_one()


async def chain_ok(rt):
    async with rt.container.read() as s:
        return (await rt.container.audit.verify_chain(s)).ok


async def snapshot(rt):
    """Risk + enforcement state that D2 must never change."""
    async with rt.container.read() as s:
        acts = [(a.id, a.status) for a in (await s.execute(select(EnforcementAction).order_by(EnforcementAction.id))).scalars()]
        restr = [(r.id, r.active) for r in (await s.execute(select(UserRestriction).order_by(UserRestriction.id))).scalars()]
    risk = {}
    async for k in rt.container.redis.scan_iter("risk:*"):
        risk[k] = await rt.container.redis.hgetall(k)
    return acts, restr, risk


# ------------------------------------------------------------------ expired locks
@pytest.mark.asyncio
async def test_expired_lock_restores_previous_state_once_and_is_audited(client, rt):
    aid = await lock(rt, "BOB0002")
    assert await state(rt, "BOB0002") == "restricted"
    await expire(rt, aid)
    out = await rt.sweep_once()
    assert out["restrictions_expired"] == 1 and out["states_restored"] == 1
    assert await state(rt, "BOB0002") == "active"
    async with rt.container.read() as s:
        a = await s.get(EnforcementAction, aid)
    assert a.status == "executed" and "lock_expired_state_restored_at" in a.result      # history kept
    assert await audit_count(rt, "enforcement.lock_expired") == 1
    assert (await rt.sweep_once())["states_restored"] == 0                               # idempotent
    assert await audit_count(rt, "enforcement.lock_expired") == 1
    assert await chain_ok(rt)


@pytest.mark.asyncio
async def test_unexpired_lock_keeps_the_account_restricted(client, rt):
    await lock(rt, "BOB0002", minutes=60)
    out = await rt.sweep_once()
    assert out["states_restored"] == 0 and await state(rt, "BOB0002") == "restricted"


@pytest.mark.asyncio
async def test_lock_expiry_does_not_lift_a_restriction_held_by_another_action(client, rt):
    async with rt.container.write() as s:
        await rt.enforcement.request(s, LEAD, ActionType.RESTRICT_RESOURCES, "EVE0005", params={"groups": ["sensitive"]})
    aid = await lock(rt, "EVE0005")              # state already restricted -> this lock does not own the state
    await expire(rt, aid)
    out = await rt.sweep_once()
    assert out["restrictions_expired"] == 1 and out["states_restored"] == 0
    assert await state(rt, "EVE0005") == "restricted"


@pytest.mark.asyncio
async def test_two_locks_restore_only_when_both_expired(client, rt):
    first = await lock(rt, "FRA0006", minutes=30)
    async with rt.container.write() as s:                     # second lock while the first still holds
        u = await s.get(OrgUser, "FRA0006")
        u.account_state = "active"
    second = await lock(rt, "FRA0006", minutes=30)
    await expire(rt, first)
    assert (await rt.sweep_once())["states_restored"] == 0
    assert await state(rt, "FRA0006") == "restricted"
    await expire(rt, second)
    assert (await rt.sweep_once())["states_restored"] == 1
    assert await state(rt, "FRA0006") == "active"


@pytest.mark.asyncio
async def test_restriction_not_owned_by_a_lock_is_left_alone(client, rt):
    async with rt.container.write() as s:
        (await s.get(OrgUser, "BOB0002")).account_state = "restricted"   # set by something this rule does not own
    assert (await rt.sweep_once())["states_restored"] == 0
    assert await state(rt, "BOB0002") == "restricted"


@pytest.mark.asyncio
async def test_suspended_account_is_never_restored_by_lock_expiry(client, rt):
    aid = await lock(rt, "BOB0002")
    async with rt.container.write() as s:
        (await s.get(OrgUser, "BOB0002")).account_state = "suspended"
    await expire(rt, aid)
    await rt.sweep_once()
    assert await state(rt, "BOB0002") == "suspended"


@pytest.mark.asyncio
async def test_lock_expiry_does_not_change_risk(client, rt):
    await client.post("/api/v1/soc/ingest/alert", headers=SERVICE, json=alert_payload("BOB0002", risk=30, severity="low"))
    risk_before = await rt.container.risk_store.get("BOB0002")
    aid = await lock(rt, "BOB0002")
    await expire(rt, aid)
    await rt.sweep_once()
    assert await rt.container.risk_store.get("BOB0002") == risk_before


# ------------------------------------------------------------------ alert <-> incident link
async def ingest(client, user, at, **kw):
    kw.setdefault("model", "if_nopsych-v1")
    r = await client.post("/api/v1/soc/ingest/alert", headers=SERVICE,
                          json=alert_payload(user, timestamp=at.isoformat(), **kw))
    assert r.status_code == 200, r.text
    return r.json()


T0 = datetime(2026, 11, 2, 10, 0, 0)


@pytest.mark.asyncio
async def test_alerts_carry_their_incident_id(client):
    a = await ingest(client, "BOB0002", T0, risk=30, severity="low")
    b = await ingest(client, "BOB0002", T0 + timedelta(hours=2), risk=30, severity="low")
    t = await ingest(client, "EVE0005", T0, risk=30, severity="low", model="soc_e2e", alert_id="e2e-EVE0005-1")
    an = await soc_token(client, "analyst2")
    rows = {x["id"]: x for x in (await client.get("/api/v1/soc/alerts?include_test=true", headers=an)).json()}
    assert rows[a["alert"]["id"]]["incident_id"] == rows[b["alert"]["id"]]["incident_id"] == a["incident_id"]
    assert rows[t["alert"]["id"]]["incident_id"] is None
    one = (await client.get(f"/api/v1/soc/alerts/{a['alert']['id']}", headers=an)).json()
    assert one["incident_id"] == a["incident_id"]
    inc = (await client.get(f"/api/v1/soc/incidents/{a['incident_id']}", headers=an)).json()
    assert {x["incident_id"] for x in inc["alerts"]} == {a["incident_id"]}


# ------------------------------------------------------------------ resolution propagation
EXPECT = {"true_positive": ("contained", None), "false_positive": ("dismissed", "false_positive"),
          "benign": ("dismissed", "benign"), "duplicate": ("dismissed", None), "inconclusive": ("open", None)}


async def two_alert_incident(client, user):
    a = await ingest(client, user, T0, risk=30, severity="low")
    b = await ingest(client, user, T0 + timedelta(hours=1), risk=30, severity="low")
    assert a["incident_id"] == b["incident_id"]
    return a["incident_id"], [a["alert"]["id"], b["alert"]["id"]]


@pytest.mark.asyncio
@pytest.mark.parametrize("resolution", list(EXPECT))
async def test_each_resolution_type_propagates_without_risk_or_enforcement_change(client, rt, resolution):
    iid, alert_ids = await two_alert_incident(client, "BOB0002")
    before = await snapshot(rt)
    lead = await soc_token(client, "lead2")
    r = await client.post(f"/api/v1/soc/incidents/{iid}/resolve", headers=lead,
                          json={"resolution": resolution, "note": "regression"})
    assert r.status_code == 200, r.text
    want_status, want_label = EXPECT[resolution]
    async with rt.container.read() as s:
        statuses = {a.id: a.status for a in (await s.execute(select(SocAlert).where(SocAlert.id.in_(alert_ids)))).scalars()}
        fb = (await s.execute(select(FalsePositiveFeedback).where(FalsePositiveFeedback.alert_id.in_(alert_ids)))).scalars().all()
    assert set(statuses.values()) == {want_status}
    assert sorted({f.label for f in fb}) == ([want_label] if want_label else [])
    assert len(fb) == (2 if want_label else 0)
    assert all(f.features.get("source") == "incident_resolution" for f in fb)
    assert await snapshot(rt) == before, "resolution must not change risk, actions or restrictions"
    tl = (await client.get(f"/api/v1/soc/incidents/{iid}", headers=lead)).json()["timeline"]
    ev = [e for e in tl if e["kind"] == "status" and e["detail"].get("to") == "resolved"][-1]["detail"]
    assert ev["risk_changed"] is False and ev["enforcement_changed"] is False
    assert len(ev["alerts_changed"]) == (0 if want_status == "open" else 2)
    assert await chain_ok(rt)


@pytest.mark.asyncio
async def test_duplicate_resolution_is_refused_and_creates_nothing(client, rt):
    iid, alert_ids = await two_alert_incident(client, "EVE0005")
    lead = await soc_token(client, "lead2")
    assert (await client.post(f"/api/v1/soc/incidents/{iid}/resolve", headers=lead,
                              json={"resolution": "false_positive"})).status_code == 200
    again = await client.post(f"/api/v1/soc/incidents/{iid}/resolve", headers=lead, json={"resolution": "benign"})
    assert again.status_code == 409
    async with rt.container.read() as s:
        fb = (await s.execute(select(FalsePositiveFeedback.label).where(
            FalsePositiveFeedback.alert_id.in_(alert_ids)))).scalars().all()
    assert sorted(fb) == ["false_positive", "false_positive"]


@pytest.mark.asyncio
async def test_reopen_restores_alerts_and_re_resolving_does_not_duplicate_feedback(client, rt):
    iid, alert_ids = await two_alert_incident(client, "FRA0006")
    lead = await soc_token(client, "lead2")
    url = f"/api/v1/soc/incidents/{iid}"
    await client.post(url + "/resolve", headers=lead, json={"resolution": "false_positive"})
    re = (await client.post(url + "/reopen", headers=lead, json={"note": "new evidence"})).json()
    assert re["status"] == "investigating"
    async with rt.container.read() as s:
        st = {a.status for a in (await s.execute(select(SocAlert).where(SocAlert.id.in_(alert_ids)))).scalars()}
    assert st == {"open"}
    await client.post(url + "/resolve", headers=lead, json={"resolution": "false_positive"})
    async with rt.container.read() as s:
        n = (await s.execute(select(func.count()).select_from(FalsePositiveFeedback).where(
            FalsePositiveFeedback.alert_id.in_(alert_ids)))).scalar_one()
        st = {a.status for a in (await s.execute(select(SocAlert).where(SocAlert.id.in_(alert_ids)))).scalars()}
    assert n == 2 and st == {"dismissed"}
    reopen_ev = [e for e in (await client.get(url, headers=lead)).json()["timeline"]
                 if e["kind"] == "status" and e["detail"].get("to") == "investigating"][-1]["detail"]
    assert len(reopen_ev["alerts_restored"]) == 2 and reopen_ev["feedback_retained"] is True
    assert await chain_ok(rt)


@pytest.mark.asyncio
async def test_only_open_alerts_change_and_existing_feedback_is_not_duplicated(client, rt):
    iid, (a1, a2) = await two_alert_incident(client, "BOB0002")
    lead = await soc_token(client, "lead2")
    # a1 already handled by the existing per-alert false-positive path (that path is unchanged by D2)
    r = await client.post("/api/v1/soc/actions/mark-false-positive", headers=lead, json={"alert_id": a1, "note": "fp"})
    assert r.status_code == 200
    await client.post(f"/api/v1/soc/incidents/{iid}/resolve", headers=lead, json={"resolution": "false_positive"})
    async with rt.container.read() as s:
        rows = (await s.execute(select(FalsePositiveFeedback.alert_id).where(
            FalsePositiveFeedback.alert_id.in_([a1, a2])))).scalars().all()
    assert sorted(rows) == sorted([a1, a2])
    ev = [e for e in (await client.get(f"/api/v1/soc/incidents/{iid}", headers=lead)).json()["timeline"]
          if e["kind"] == "status" and e["detail"].get("to") == "resolved"][-1]["detail"]
    assert [c["alert_id"] for c in ev["alerts_changed"]] == [a2]
    assert ev["alerts_left_unchanged"] == [{"alert_id": a1, "status": "dismissed"}]
