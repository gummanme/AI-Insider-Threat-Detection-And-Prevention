"""Phase C4: risk history records every risk change and never changes risk itself."""
from datetime import datetime, timedelta

import pytest
from sqlalchemy import select

from backend.app.infrastructure.iam.db_models import RiskHistory
from backend.tests.iam.conftest import SERVICE, alert_payload, soc_token

BASE = datetime(2026, 11, 2, 10, 0, 0)


async def ingest(client, user, risk, at, model="if_nopsych-v1", **kw):
    r = await client.post("/api/v1/soc/ingest/alert", headers=SERVICE,
                          json=alert_payload(user, risk=risk, severity="medium", timestamp=at.isoformat(), model=model, **kw))
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.asyncio
async def test_each_alert_records_before_and_after(client, rt):
    a = await ingest(client, "BOB0002", 30, BASE)
    b = await ingest(client, "BOB0002", 30, BASE + timedelta(hours=24))      # 30 decays to 15, then 30 + 0.25*15
    lead = await soc_token(client, "lead1")
    h = (await client.get("/api/v1/soc/risk/BOB0002/history", headers=lead)).json()
    ch = h["changes"]
    assert [c["alert_id"] for c in ch] == [a["alert"]["id"], b["alert"]["id"]]
    assert ch[0]["risk_before"] == 0.0 and ch[0]["risk_after"] == 30.0 and ch[0]["delta"] == 30.0
    assert ch[1]["risk_before"] == 15.0 and ch[1]["risk_after"] == 33.75
    assert ch[1]["risk_after"] == b["user_risk"]
    assert all(c["source"] == "live" and c["cause"] == "alert" and not c["is_test"] for c in ch)
    assert h["half_life_hours"] == 24 and "current_risk" in h


@pytest.mark.asyncio
async def test_false_positive_records_the_reduction(client, rt):
    a = await ingest(client, "EVE0005", 60, datetime.utcnow())
    lead = await soc_token(client, "lead2")
    r = await client.post("/api/v1/soc/actions/mark-false-positive", headers=lead,
                          json={"alert_id": a["alert"]["id"], "note": "approved"})
    assert r.status_code == 200, r.text
    ch = (await client.get("/api/v1/soc/risk/EVE0005/history", headers=lead)).json()["changes"]
    fp = [c for c in ch if c["cause"] == "false_positive"]
    assert len(fp) == 1 and fp[0]["actor"] == "lead2" and fp[0]["delta"] < 0
    assert fp[0]["risk_after"] == r.json()["user_risk"]


@pytest.mark.asyncio
async def test_test_generated_alerts_are_flagged_and_can_be_hidden(client):
    await ingest(client, "FRA0006", 40, BASE, model="soc_e2e", alert_id="e2e-FRA0006-9")
    await ingest(client, "FRA0006", 40, BASE + timedelta(hours=1))
    lead = await soc_token(client, "lead1")
    every = (await client.get("/api/v1/soc/risk/FRA0006/history", headers=lead)).json()["changes"]
    real = (await client.get("/api/v1/soc/risk/FRA0006/history?include_test=false", headers=lead)).json()["changes"]
    assert [c["is_test"] for c in every] == [True, False] and len(real) == 1


@pytest.mark.asyncio
async def test_recording_does_not_change_risk(client, rt):
    await ingest(client, "BOB0002", 50, BASE)
    stored = await rt.container.risk_store.get("BOB0002")
    async with rt.container.read() as s:
        rows = (await s.execute(select(RiskHistory).where(RiskHistory.user_id == "BOB0002"))).scalars().all()
    assert len(rows) == 1 and rows[0].risk_after == stored[0] == 50.0


@pytest.mark.asyncio
async def test_risk_history_access(client):
    assert (await client.get("/api/v1/soc/risk/BOB0002/history")).status_code == 401
    an = await soc_token(client, "analyst2")
    assert (await client.get("/api/v1/soc/risk/BOB0002/history", headers=an)).status_code == 200
    assert (await client.get("/api/v1/soc/risk/NOPE000/history", headers=an)).status_code == 404
