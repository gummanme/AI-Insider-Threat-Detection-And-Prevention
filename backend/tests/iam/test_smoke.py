import pytest

from backend.tests.iam.conftest import SERVICE, alert_payload, soc_token

pytestmark = pytest.mark.asyncio


async def test_ingest_then_dashboard_lists(client):
    r = await client.post("/api/v1/soc/ingest/alert", json=alert_payload("BOB0002"), headers=SERVICE)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["alert"]["user"] == "BOB0002"
    h = await soc_token(client, "analyst1")
    alerts = await client.get("/api/alerts", headers=h)
    assert alerts.status_code == 200 and len(alerts.json()) == 1
    stats = (await client.get("/api/v1/soc/stats", headers=h)).json()
    assert stats["open_alerts"] == 1
