import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.presentation.api.dependencies import get_threat_repository, get_current_active_user
from backend.app.domain.models.user import Role, RoleName, User
from backend.app.domain.models.threat import ThreatSessionResponse, ThreatUserAggregationResponse
from backend.app.application.interfaces.threat_repository import IThreatRepository

class MockThreatRepository(IThreatRepository):
    async def get_threats(self, **kwargs):
        mock_item = ThreatSessionResponse(
            session_id="test_session",
            user="test_user",
            pc="test_pc",
            final_risk_score=0.9,
            risk_level="HIGH",
            flag_count=2,
            if_flag=True,
            lstm_flag=True,
            gnn_flag=False
        )
        return [mock_item], 1

    async def get_session(self, session_id: str):
        if session_id == "test_session":
            return ThreatSessionResponse(
                session_id="test_session",
                user="test_user",
                pc="test_pc",
                final_risk_score=0.9,
                risk_level="HIGH",
                flag_count=2,
                if_flag=True,
                lstm_flag=True,
                gnn_flag=False
            )
        return None

    async def get_user_aggregation(self, user_id: str):
        if user_id == "test_user":
            return ThreatUserAggregationResponse(
                user="test_user",
                session_count=10,
                high_critical_count=2,
                mean_risk=0.4,
                max_risk=0.9,
                avg_model_agreement=0.5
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

app.dependency_overrides[get_threat_repository] = lambda: MockThreatRepository()
app.dependency_overrides[get_current_active_user] = mock_get_current_active_user

client = TestClient(app)

def test_get_threats_success():
    response = client.get("/api/v1/threats?page=1&page_size=10")
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 1
    assert data["items"][0]["session_id"] == "test_session"

def test_get_session_threat_success():
    response = client.get("/api/v1/threats/test_session")
    assert response.status_code == 200
    data = response.json()
    assert data["session_id"] == "test_session"
    assert data["risk_level"] == "HIGH"

def test_get_session_threat_not_found():
    response = client.get("/api/v1/threats/unknown")
    assert response.status_code == 404

def test_get_user_risk_aggregation_success():
    response = client.get("/api/v1/users/test_user/risk")
    assert response.status_code == 200
    data = response.json()
    assert data["user"] == "test_user"
    assert data["session_count"] == 10

def test_get_user_risk_aggregation_not_found():
    response = client.get("/api/v1/users/unknown/risk")
    assert response.status_code == 404
