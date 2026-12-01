"""GET /soc/alerts/{id}/explanation: model evidence for an alert, read from the detection pipeline's own outputs."""
import pytest

from backend.tests.iam.conftest import SERVICE, alert_payload, soc_token


@pytest.mark.asyncio
async def test_explanation_requires_a_soc_session_and_a_known_alert(client):
    assert (await client.get("/api/v1/soc/alerts/1/explanation")).status_code == 401
    h = await soc_token(client, "analyst2")
    assert (await client.get("/api/v1/soc/alerts/999999/explanation", headers=h)).status_code == 404


@pytest.mark.asyncio
async def test_rule_based_alert_says_honestly_that_it_has_no_shap(client):
    r = await client.post("/api/v1/soc/ingest/alert", headers=SERVICE,
                          json=alert_payload("ALI0001", risk=45, alert_id="rule-scenario-1"))
    alert_id = r.json()["alert"]["id"]
    h = await soc_token(client, "analyst2")
    j = (await client.get(f"/api/v1/soc/alerts/{alert_id}/explanation", headers=h)).json()
    assert j["available"] is False and j["shap"] == [] and "rule-based" in j["reason"]


@pytest.mark.asyncio
async def test_model_alert_carries_its_scores_and_session(client):
    payload = alert_payload("ALI0001", risk=80, alert_id="live-demo-session")
    payload["features"] = {"scores": {"if_score_norm": 0.9, "final_risk_score": 0.7}, "flags": {"if": True},
                           "source_session_id": "no-such-session"}
    alert_id = (await client.post("/api/v1/soc/ingest/alert", headers=SERVICE, json=payload)).json()["alert"]["id"]
    h = await soc_token(client, "analyst2")
    j = (await client.get(f"/api/v1/soc/alerts/{alert_id}/explanation", headers=h)).json()
    assert j["model_scores"] == {"if_score_norm": 0.9, "final_risk_score": 0.7} and j["model_flags"] == {"if": True}
    assert j["available"] is False                      # unknown session: nothing is invented
