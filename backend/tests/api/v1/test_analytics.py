"""
Tests for GET /api/v1/analytics/models.

Validates that the analytics endpoint returns the correct structure
and the expected values from the pre-computed AI pipeline metrics.
Uses a mock analytics repository to avoid file system dependencies.
"""
import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.presentation.api.dependencies import (
    get_analytics_repository,
    get_current_active_user,
)
from backend.app.domain.models.user import Role, RoleName, User
from backend.app.domain.models.analytics import (
    FusionAnalytics,
    GNNAnalytics,
    IsolationForestAnalytics,
    LSTMAnalytics,
    ModelAgreement,
    ModelAnalyticsResponse,
    RiskDistribution,
    ScoreStats,
    TopSuspiciousUser,
)
from backend.app.application.interfaces.analytics_repository import IAnalyticsRepository


# ---------------------------------------------------------------------------
# Mock repository — returns a fixed response matching the real pipeline values
# ---------------------------------------------------------------------------

_MOCK_RESPONSE = ModelAnalyticsResponse(
    isolation_forest=IsolationForestAnalytics(
        total_sessions=470591,
        normal_sessions=461179,
        anomaly_sessions=9412,
        anomaly_rate_pct=2.00,
        training_duration_seconds=9.14,
        n_estimators=200,
        contamination=0.02,
        n_features=16,
        score_stats=ScoreStats(
            mean=0.440238,
            std=0.057163,
            score_min=0.365455,
            score_max=0.741842,
            p95=0.556847,
            p99=0.669167,
        ),
        accuracy=None,
    ),
    lstm=LSTMAnalytics(
        total_sessions=470591,
        normal_sessions=447006,
        anomaly_sessions=23585,
        anomaly_rate_pct=5.0118,
        training_duration_seconds=1585.21,
        best_val_loss=0.126041,
        final_train_loss=0.129031,
        reconstruction_error_mean=0.043249,
        reconstruction_error_std=0.152927,
        threshold=0.307704,
        train_losses=[0.636603, 0.287139, 0.227584, 0.201345, 0.184082,
                      0.169504, 0.156243, 0.144616, 0.134948, 0.129031],
        val_losses=[0.349664, 0.255268, 0.211489, 0.192295, 0.17646,
                    0.161116, 0.149628, 0.139194, 0.130126, 0.126041],
        score_stats=ScoreStats(
            mean=0.043249,
            std=0.152927,
            score_min=0.000273,
            score_max=4.32938,
            p95=0.308904,
            p99=0.843015,
        ),
        accuracy=None,
    ),
    gnn=GNNAnalytics(
        total_users=1000,
        normal_users=950,
        anomalous_users=50,
        anomaly_rate_pct=5.00,
        graph_nodes=2003,
        graph_edges=48542,
        training_duration_seconds=16.91,
        threshold=0.020021,
        score_stats=ScoreStats(
            mean=0.008303,
            std=0.006039,
            score_min=0.0,
            score_max=0.0509,
            p95=0.020021,
        ),
        accuracy=None,
    ),
    fusion=FusionAnalytics(
        total_sessions=470591,
        weights={"isolation_forest": 0.33, "lstm": 0.33, "gnn": 0.34},
        risk_distribution=RiskDistribution(
            low=433831,
            medium=35570,
            high=1190,
            critical=0,
        ),
        model_agreement=ModelAgreement(
            zero_models=419017,
            one_model=42554,
            two_models=7610,
            three_models=1410,
        ),
        top_suspicious_users=[
            TopSuspiciousUser(
                rank=1,
                user="AVM0947",
                mean_risk_score=0.601151,
                max_risk_score=0.68989,
                total_sessions=375,
                risk_level="HIGH",
            ),
        ],
    ),
)


class MockAnalyticsRepository(IAnalyticsRepository):
    async def get_model_analytics(self) -> ModelAnalyticsResponse:
        return _MOCK_RESPONSE


def mock_active_user():
    return User(
        id="test_admin",
        email="admin@test.com",
        hashed_password="hashed",
        is_active=True,
        role_id="role_admin",
        role=Role(id="role_admin", name=RoleName.ADMIN),
    )


# Register overrides before TestClient instantiation
app.dependency_overrides[get_analytics_repository] = lambda: MockAnalyticsRepository()
app.dependency_overrides[get_current_active_user] = mock_active_user

client = TestClient(app)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_analytics_endpoint_returns_200():
    """The analytics endpoint should respond with HTTP 200."""
    response = client.get("/api/v1/analytics/models")
    assert response.status_code == 200, response.text


def test_analytics_response_has_all_sections():
    """The response should contain all four AI model sections."""
    data = client.get("/api/v1/analytics/models").json()
    assert "isolation_forest" in data
    assert "lstm" in data
    assert "gnn" in data
    assert "fusion" in data


def test_isolation_forest_anomaly_count():
    """Isolation Forest should report 9,412 anomalous sessions."""
    data = client.get("/api/v1/analytics/models").json()
    assert data["isolation_forest"]["anomaly_sessions"] == 9412
    assert data["isolation_forest"]["total_sessions"] == 470591
    assert data["isolation_forest"]["anomaly_rate_pct"] == pytest.approx(2.00, abs=0.01)


def test_lstm_anomaly_count():
    """LSTM should report 23,585 anomalous sessions."""
    data = client.get("/api/v1/analytics/models").json()
    assert data["lstm"]["anomaly_sessions"] == 23585
    assert data["lstm"]["total_sessions"] == 470591
    assert data["lstm"]["anomaly_rate_pct"] == pytest.approx(5.01, abs=0.01)


def test_gnn_anomaly_count():
    """GNN should report 50 anomalous users out of 1,000."""
    data = client.get("/api/v1/analytics/models").json()
    assert data["gnn"]["anomalous_users"] == 50
    assert data["gnn"]["total_users"] == 1000
    assert data["gnn"]["anomaly_rate_pct"] == pytest.approx(5.00, abs=0.01)


def test_fusion_risk_distribution():
    """Fusion engine should report the correct risk distribution."""
    data = client.get("/api/v1/analytics/models").json()
    rd = data["fusion"]["risk_distribution"]
    assert rd["low"] == 433831
    assert rd["medium"] == 35570
    assert rd["high"] == 1190
    assert rd["critical"] == 0


def test_model_agreement_three_models():
    """3-model agreement count should be 1,410."""
    data = client.get("/api/v1/analytics/models").json()
    assert data["fusion"]["model_agreement"]["three_models"] == 1410
    assert data["fusion"]["model_agreement"]["zero_models"] == 419017


def test_accuracy_is_null():
    """Ground-truth accuracy should be null (no labels available)."""
    data = client.get("/api/v1/analytics/models").json()
    assert data["isolation_forest"]["accuracy"] is None
    assert data["lstm"]["accuracy"] is None
    assert data["gnn"]["accuracy"] is None


def test_lstm_training_metrics():
    """LSTM training metrics should be present and correct."""
    data = client.get("/api/v1/analytics/models").json()
    lstm = data["lstm"]
    assert lstm["best_val_loss"] == pytest.approx(0.126041, abs=1e-4)
    assert lstm["threshold"] == pytest.approx(0.307704, abs=1e-4)
    assert len(lstm["train_losses"]) == 10


def test_top_suspicious_users_present():
    """Top suspicious users list should be present in the response."""
    data = client.get("/api/v1/analytics/models").json()
    users = data["fusion"]["top_suspicious_users"]
    assert len(users) >= 1
    assert users[0]["user"] == "AVM0947"
    assert users[0]["rank"] == 1
