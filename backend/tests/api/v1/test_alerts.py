import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.presentation.api.dependencies import get_alert_repository, get_current_active_user
from backend.app.domain.models.user import Role, RoleName, User
from backend.app.domain.models.alert import (
    AlertBaseResponse,
    AlertContextResponse,
    AlertExplanationResponse,
    ModelScores,
    ShapEvidence,
    ShapFeature,
    GraphEvidence,
    BehavioralEvidence
)
from backend.app.application.interfaces.alert_repository import IAlertRepository

class MockAlertRepository(IAlertRepository):
    async def get_alerts(self, **kwargs):
        mock_item = AlertBaseResponse(
            alert_id="test_session",
            session_id="test_session",
            user="test_user",
            pc="test_pc",
            final_risk_score=0.95,
            risk_level="CRITICAL",
            flag_count=3,
            if_flag=True,
            lstm_flag=True,
            gnn_flag=True,
            timestamp=None
        )
        return [mock_item], 1

    async def get_alert_context(self, session_id: str):
        if session_id == "test_session":
            return AlertContextResponse(
                session_id="test_session",
                user="test_user",
                pc="test_pc",
                model_scores=ModelScores(
                    final_risk_score=0.95,
                    if_score=0.9,
                    lstm_score=0.9,
                    gnn_score=0.9,
                    flag_count=3
                ),
                shap_evidence=ShapEvidence(
                    top_features=[
                        ShapFeature(feature="test_feat", feature_value=1.0, contribution=-0.5, direction="anomalous")
                    ]
                ),
                graph_evidence=GraphEvidence(relationships=None),
                behavioral_evidence=BehavioralEvidence(session_event_count=50)
            )
        return None

    async def get_alert_explanation(self, session_id: str):
        if session_id == "test_session":
            return AlertExplanationResponse(
                session_id="test_session",
                risk_level="CRITICAL",
                final_risk_score=0.95,
                model_agreement=3,
                top_shap_features=["test_feat"],
                graph_context={"user_historical_pcs": 5},
                grounded_explanation="This is a test explanation."
            )
        return None

def mock_get_current_active_user():
    return User(
        id="test_admin",
        email="admin@test.com",
        hashed_password="hashed",
        is_active=True,
        role_id="role_admin",
        role=Role(id="role_admin", name=RoleName.ADMIN),
    )

app.dependency_overrides[get_alert_repository] = lambda: MockAlertRepository()
app.dependency_overrides[get_current_active_user] = mock_get_current_active_user

client = TestClient(app)

def test_get_alerts_success():
    response = client.get("/api/v1/alerts?page=1&page_size=10")
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 1
    assert data["items"][0]["alert_id"] == "test_session"

def test_get_alert_context_success():
    response = client.get("/api/v1/alerts/test_session")
    assert response.status_code == 200
    data = response.json()
    assert data["session_id"] == "test_session"
    assert "model_scores" in data
    assert "shap_evidence" in data
    assert data["model_scores"]["final_risk_score"] == 0.95

def test_get_alert_context_not_found():
    response = client.get("/api/v1/alerts/unknown")
    assert response.status_code == 404

def test_get_alert_explanation_success():
    response = client.get("/api/v1/alerts/test_session/explanation")
    assert response.status_code == 200
    data = response.json()
    assert data["session_id"] == "test_session"
    assert data["grounded_explanation"] == "This is a test explanation."

def test_get_alert_explanation_not_found():
    response = client.get("/api/v1/alerts/unknown/explanation")
    assert response.status_code == 404
