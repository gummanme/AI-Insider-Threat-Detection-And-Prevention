"""Phase C3: incident grouping and lifecycle. Incidents must never change risk, alert status or enforcement."""
from datetime import datetime, timedelta

import pytest
from sqlalchemy import select

from backend.app.infrastructure.iam.db_models import AuditLogEntry, EnforcementAction, SocAlert
from backend.tests.iam.conftest import SERVICE, alert_payload, soc_token

BASE = datetime(2026, 11, 2, 10, 0, 0)


async def ingest(client, user, threat="Bulk file download before resignation", severity="medium", risk=45, at=BASE, **kw):
    kw.setdefault("model", "if_nopsych-v1")
    r = await client.post("/api/v1/soc/ingest/alert", headers=SERVICE,
                          json=alert_payload(user, threat=threat, severity=severity, risk=risk,
                                             timestamp=at.isoformat(), **kw))
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.asyncio
async def test_related_alerts_group_into_one_incident_and_a_gap_opens_a_new_one(client):
    a = await ingest(client, "BOB0002", at=BASE)
    b = await ingest(client, "BOB0002", threat="Unusual data upload to personal cloud", severity="high", risk=60,
                     at=BASE + timedelta(hours=5))
    c = await ingest(client, "EVE0005", at=BASE + timedelta(hours=1))
    assert a["incident_id"] == b["incident_id"] != c["incident_id"]
    lead = await soc_token(client, "lead1")
    inc = (await client.get(f"/api/v1/soc/incidents/{a['incident_id']}", headers=lead)).json()
    assert inc["alert_count"] == 2 and inc["severity"] == "high" and inc["max_risk"] == 60
    assert inc["title"] == "Bulk file download before resignation (+1 more type)"
    assert [e["kind"] for e in inc["timeline"]] == ["created", "alert_added", "alert_added"]
    later = await ingest(client, "BOB0002", at=BASE + timedelta(hours=5 + 30))
    assert later["incident_id"] != a["incident_id"]
    new = (await client.get(f"/api/v1/soc/incidents/{later['incident_id']}", headers=lead)).json()
    assert new["related_incident_id"] == a["incident_id"]


@pytest.mark.asyncio
async def test_test_generated_alerts_are_never_grouped(client):
    r = await ingest(client, "FRA0006", model="soc_e2e", alert_id="e2e-FRA0006-1")
    assert r["incident_id"] is None
    lead = await soc_token(client, "lead1")
    assert (await client.get("/api/v1/soc/incidents?user=FRA0006", headers=lead)).json() == []


@pytest.mark.asyncio
async def test_full_lifecycle_with_roles(client):
    iid = (await ingest(client, "BOB0002"))["incident_id"]
    an = await soc_token(client, "analyst2")
    lead = await soc_token(client, "lead2")
    url = f"/api/v1/soc/incidents/{iid}"
    assert (await client.post(url + "/close", headers=lead)).status_code == 409          # open -> closed not allowed
    ack = (await client.post(url + "/acknowledge", headers=an)).json()
    assert ack["status"] == "acknowledged" and ack["assignee"] == "analyst2"
    assert (await client.post(url + "/investigate", headers=an)).json()["status"] == "investigating"
    assert (await client.post(url + "/notes", headers=an, json={"text": "Checked with the manager."})).status_code == 200
    assert (await client.post(url + "/resolve", headers=an, json={"resolution": "maybe"})).status_code == 409
    res = (await client.post(url + "/resolve", headers=an, json={"resolution": "false_positive", "note": "approved work"})).json()
    assert res["status"] == "resolved" and res["resolution"] == "false_positive" and res["resolved_by"] == "analyst2"
    assert (await client.post(url + "/close", headers=an)).status_code == 403
    assert (await client.post(url + "/close", headers=lead)).json()["status"] == "closed"
    assert (await client.post(url + "/reopen", headers=an)).status_code == 403
    re = (await client.post(url + "/reopen", headers=lead, json={"note": "new evidence"})).json()
    assert re["status"] == "investigating" and re["resolution"] is None
    kinds = [e["kind"] for e in (await client.get(url, headers=an)).json()["timeline"]]
    assert kinds.count("status") == 5 and "note" in kinds


@pytest.mark.asyncio
async def test_resolved_incident_does_not_absorb_new_alerts(client):
    iid = (await ingest(client, "EVE0005"))["incident_id"]
    lead = await soc_token(client, "lead2")
    await client.post(f"/api/v1/soc/incidents/{iid}/resolve", headers=lead, json={"resolution": "benign"})
    nxt = await ingest(client, "EVE0005", at=BASE + timedelta(hours=1))
    assert nxt["incident_id"] != iid


@pytest.mark.asyncio
async def test_incidents_never_change_risk_or_actions(client, rt):
    # Phase D2: a resolution now sets its open alerts' status (here false_positive -> dismissed); risk and
    # enforcement actions must still never change (detailed cases in test_d2_lifecycle.py).
    r = await ingest(client, "BOB0002", severity="high", risk=75)
    iid = r["incident_id"]
    risk_before = await rt.container.risk.current("BOB0002")

    async def snapshot():
        async with rt.container.read() as s:
            alerts = {a.id: a.status for a in (await s.execute(select(SocAlert))).scalars().all()}
            acts = [(x.id, x.status) for x in (await s.execute(select(EnforcementAction))).scalars().all()]
        return alerts, acts
    alerts_before, acts_before = await snapshot()
    lead = await soc_token(client, "lead2")
    for step, body in (("acknowledge", None), ("investigate", None), ("resolve", {"resolution": "false_positive"}),
                       ("close", None)):
        assert (await client.post(f"/api/v1/soc/incidents/{iid}/{step}", headers=lead, json=body)).status_code == 200
    alerts_after, acts_after = await snapshot()
    assert acts_after == acts_before
    assert alerts_after == {**alerts_before, r["alert"]["id"]: "dismissed"}
    assert abs(await rt.container.risk.current("BOB0002") - risk_before) < 1.0     # only time decay, no forgiveness


@pytest.mark.asyncio
async def test_self_rule_and_assignment_checks(client):
    iid = (await ingest(client, "ANL0001"))["incident_id"]          # analyst1's own employee identity
    a1 = await soc_token(client, "analyst1")
    assert (await client.post(f"/api/v1/soc/incidents/{iid}/acknowledge", headers=a1)).status_code == 403
    lead = await soc_token(client, "lead2")
    url = f"/api/v1/soc/incidents/{iid}/assign"
    assert (await client.post(url, headers=lead, json={"assignee": "nobody"})).status_code == 404
    assert (await client.post(url, headers=lead, json={"assignee": "analyst1"})).status_code == 403
    assert (await client.post(url, headers=lead, json={"assignee": "analyst2"})).json()["assignee"] == "analyst2"


@pytest.mark.asyncio
async def test_incident_changes_are_audited_and_counted(client, rt):
    iid = (await ingest(client, "BOB0002"))["incident_id"]
    lead = await soc_token(client, "lead2")
    await client.post(f"/api/v1/soc/incidents/{iid}/acknowledge", headers=lead)
    async with rt.container.read() as s:
        kinds = (await s.execute(select(AuditLogEntry.event_type).where(
            AuditLogEntry.event_type.like("incident.%")))).scalars().all()
        report = await rt.container.audit.verify_chain(s)
    assert {"incident.created", "incident.alert_added", "incident.status"} <= set(kinds)
    assert report.ok
    counts = (await client.get("/api/v1/soc/incidents/counts", headers=lead)).json()
    assert counts["acknowledged"] == 1 and counts["active"] == 1
    stats = (await client.get("/api/v1/soc/stats", headers=lead)).json()
    assert stats["active_incidents"] == 1 and stats["unassigned_incidents"] == 0
    assert (await client.get("/api/v1/soc/incidents")).status_code == 401
