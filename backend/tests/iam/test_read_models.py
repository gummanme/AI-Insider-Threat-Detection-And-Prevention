"""Phase D1: server-side read models exclude test-generated data by default and never double-count."""
from pathlib import Path

import pytest

from backend.tests.iam.conftest import SERVICE, alert_payload, soc_token

ROOT = Path(__file__).resolve().parents[3]
MANIFEST = ROOT / "models" / "deployed" / "if_nopsych-v1.manifest.json"


async def ingest(client, user, **kw):
    r = await client.post("/api/v1/soc/ingest/alert", headers=SERVICE, json=alert_payload(user, **kw))
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.asyncio
async def test_stats_and_lists_exclude_test_alerts_by_default(client):
    real = await ingest(client, "BOB0002", risk=75)                                   # genuine (fixture model)
    test = await ingest(client, "EVE0005", risk=75, model="soc_latency", alert_id="lat-EVE0005-1")
    assert real["actions"] and test["actions"]
    an = await soc_token(client, "analyst2")

    st = (await client.get("/api/v1/soc/stats", headers=an)).json()
    every = (await client.get("/api/v1/soc/stats?include_test=true", headers=an)).json()
    assert st["open_alerts"] == 1 and every["open_alerts"] == 2
    assert st["test_data"] == {"excluded": True, "test_alerts_total": 1, "test_alerts_open": 1}
    assert every["test_data"]["excluded"] is False
    assert st["actions_taken"] == len([a for a in real["actions"] if a["status"] == "executed"])
    assert every["actions_taken"] > st["actions_taken"]

    alerts = (await client.get("/api/v1/soc/alerts", headers=an)).json()
    assert [a["user"] for a in alerts] == ["BOB0002"] and alerts[0]["is_test"] is False
    all_alerts = (await client.get("/api/v1/soc/alerts?include_test=true", headers=an)).json()
    assert {a["user"]: a["is_test"] for a in all_alerts} == {"BOB0002": False, "EVE0005": True}

    log = (await client.get("/api/v1/soc/actions/log", headers=an)).json()
    assert log and {x["user"] for x in log} == {"BOB0002"}
    log_all = (await client.get("/api/v1/soc/actions/log?include_test=true", headers=an)).json()
    assert {x["user"] for x in log_all} == {"BOB0002", "EVE0005"}
    compat = (await client.get("/api/alerts", headers=an)).json()
    assert [a["user"] for a in compat] == ["BOB0002"]


@pytest.mark.asyncio
async def test_overview_is_consistent_with_stats_and_incidents(client):
    await ingest(client, "BOB0002", risk=45, severity="critical")
    await ingest(client, "FRA0006", risk=45, model="soc_e2e", alert_id="e2e-FRA0006-1")
    an = await soc_token(client, "analyst2")
    ov = (await client.get("/api/v1/soc/overview", headers=an)).json()
    st = (await client.get("/api/v1/soc/stats", headers=an)).json()
    assert ov["alerts"]["open"] == st["open_alerts"] == 1
    assert ov["alerts"]["open_by_severity"] == {"critical": 1}
    assert ov["incidents"]["active"] == 1 == st["active_incidents"]     # the test alert opened no incident
    assert ov["test_data"]["test_alerts_open"] == 1
    assert ov["detection"]["loaded"] is False and ov["audit"]["last_seq"] >= 1
    assert (await client.get("/api/v1/soc/overview")).status_code == 401


@pytest.mark.skipif(not MANIFEST.exists(), reason="deployed model not built")
@pytest.mark.asyncio
async def test_shadow_summary_uses_one_source_by_default(client, rt):
    from backend.app.application.detection.shadow import ShadowScoringService
    from backend.app.infrastructure.ml.isolation_forest_runtime import IsolationForestRuntime
    from backend.tests.iam.test_shadow_detection import _batch
    rt.shadow = ShadowScoringService(IsolationForestRuntime.load(MANIFEST), rt.container.policy_engine)
    async with rt.container.write() as s:
        await rt.shadow.register(s)
    # the same three sessions scored under two sources (as the CERT and event replays do)
    for src, prefix in (("test", "s"), ("api", "s2")):
        r = await client.post("/api/v1/detection/shadow/score", headers=SERVICE,
                              json={"source": src, "sessions": _batch(prefix=prefix)})
        assert r.status_code == 200
    an = await soc_token(client, "analyst2")
    d = (await client.get("/api/v1/detection/shadow/summary", headers=an)).json()
    assert d["source"] == "api" and d["sessions"] == 3 and d["double_counting_possible"] is False
    assert d["available_sources"] == {"test": 3, "api": 3}
    a = (await client.get("/api/v1/detection/shadow/summary?source=all", headers=an)).json()
    assert a["sessions"] == 6 and a["double_counting_possible"] is True
    ov = (await client.get("/api/v1/soc/overview", headers=an)).json()
    assert ov["detection"]["shadow_source"] == "api" and ov["detection"]["shadow_sessions"] == 3
