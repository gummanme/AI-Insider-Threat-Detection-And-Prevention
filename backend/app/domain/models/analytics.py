"""
Domain models for AI Model Analytics.

These Pydantic models represent the structured response for
GET /api/v1/analytics/models, aggregating results from all
AI pipeline components: Isolation Forest, LSTM Autoencoder,
GNN, and the Fusion Engine.

IMPORTANT: Anomaly rates are NOT classification accuracy.
The dataset has no ground-truth labels, so accuracy/precision/
recall are not computable. Any such fields will be None.
"""
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class ScoreStats(BaseModel):
    """Descriptive statistics for a model's anomaly score distribution."""
    mean: float = Field(..., description="Mean anomaly score across all sessions")
    std: float = Field(..., description="Standard deviation of anomaly scores")
    score_min: float = Field(..., description="Minimum observed anomaly score")
    score_max: float = Field(..., description="Maximum observed anomaly score")
    p95: float = Field(..., description="95th percentile anomaly score")
    p99: Optional[float] = Field(None, description="99th percentile anomaly score")

    model_config = ConfigDict(from_attributes=True)


class IsolationForestAnalytics(BaseModel):
    """Analytics summary for the Isolation Forest model."""
    total_sessions: int = Field(..., description="Total sessions analyzed")
    normal_sessions: int = Field(..., description="Sessions classified as normal")
    anomaly_sessions: int = Field(..., description="Sessions flagged as anomalous")
    anomaly_rate_pct: float = Field(..., description="Anomaly rate as percentage (NOT accuracy)")
    training_duration_seconds: float = Field(..., description="Model training duration in seconds")
    n_estimators: int = Field(..., description="Number of trees in the ensemble")
    contamination: float = Field(..., description="Contamination parameter used at training time")
    n_features: int = Field(..., description="Number of input features")
    score_stats: ScoreStats = Field(..., description="Score distribution statistics")
    accuracy: None = Field(None, description="Ground-truth accuracy: Not available (no labelled dataset)")

    model_config = ConfigDict(from_attributes=True)


class LSTMAnalytics(BaseModel):
    """Analytics summary for the LSTM Autoencoder model."""
    total_sessions: int = Field(..., description="Total sessions analyzed")
    normal_sessions: int = Field(..., description="Sessions classified as normal")
    anomaly_sessions: int = Field(..., description="Sessions flagged as anomalous")
    anomaly_rate_pct: float = Field(..., description="Anomaly rate as percentage (NOT accuracy)")
    training_duration_seconds: float = Field(..., description="Model training duration in seconds")
    best_val_loss: float = Field(..., description="Best validation loss achieved during training")
    final_train_loss: float = Field(..., description="Final training loss")
    reconstruction_error_mean: float = Field(..., description="Mean reconstruction error across all sessions")
    reconstruction_error_std: float = Field(..., description="Std dev of reconstruction error")
    threshold: float = Field(..., description="Anomaly detection threshold (95th percentile of training errors)")
    train_losses: List[float] = Field(..., description="Training loss per epoch")
    val_losses: List[float] = Field(..., description="Validation loss per epoch")
    score_stats: ScoreStats = Field(..., description="Score distribution statistics")
    accuracy: None = Field(None, description="Ground-truth accuracy: Not available (no labelled dataset)")

    model_config = ConfigDict(from_attributes=True)


class GNNAnalytics(BaseModel):
    """Analytics summary for the Graph Neural Network (GraphSAGE Autoencoder)."""
    total_users: int = Field(..., description="Total unique users in the graph")
    normal_users: int = Field(..., description="Users classified as normal")
    anomalous_users: int = Field(..., description="Users flagged as anomalous")
    anomaly_rate_pct: float = Field(..., description="Anomaly rate as percentage (NOT accuracy)")
    graph_nodes: int = Field(..., description="Total graph nodes (users + PCs)")
    graph_edges: int = Field(..., description="Total graph edges (undirected)")
    training_duration_seconds: float = Field(..., description="Model training duration in seconds")
    threshold: float = Field(..., description="GNN anomaly threshold (95th percentile)")
    score_stats: ScoreStats = Field(..., description="Score distribution statistics")
    accuracy: None = Field(None, description="Ground-truth accuracy: Not available (no labelled dataset)")

    model_config = ConfigDict(from_attributes=True)


class RiskDistribution(BaseModel):
    """Final risk level distribution from the Fusion Engine."""
    low: int = Field(..., description="Sessions classified as LOW risk")
    medium: int = Field(..., description="Sessions classified as MEDIUM risk")
    high: int = Field(..., description="Sessions classified as HIGH risk")
    critical: int = Field(..., description="Sessions classified as CRITICAL risk")

    model_config = ConfigDict(from_attributes=True)


class ModelAgreement(BaseModel):
    """
    Distribution of how many models simultaneously flagged each session.
    Sessions flagged by multiple independent models are stronger candidates for investigation.
    """
    zero_models: int = Field(..., description="Sessions flagged by 0 models (no anomaly signal)")
    one_model: int = Field(..., description="Sessions flagged by exactly 1 model")
    two_models: int = Field(..., description="Sessions flagged by exactly 2 models")
    three_models: int = Field(..., description="Sessions flagged by all 3 models (strongest signal)")

    model_config = ConfigDict(from_attributes=True)


class TopSuspiciousUser(BaseModel):
    """A user ranked by mean fusion risk score across all their sessions."""
    rank: int = Field(..., description="Rank (1 = highest risk)")
    user: str = Field(..., description="User ID")
    mean_risk_score: float = Field(..., description="Mean fusion risk score across all sessions (0–1)")
    max_risk_score: float = Field(..., description="Maximum risk score observed for this user")
    total_sessions: int = Field(..., description="Total number of recorded sessions for this user")
    risk_level: str = Field(..., description="Categorical risk level for this user (based on mean score)")

    model_config = ConfigDict(from_attributes=True)


class FusionAnalytics(BaseModel):
    """Analytics summary for the Fusion Engine."""
    total_sessions: int = Field(..., description="Total sessions processed by fusion engine")
    weights: Dict[str, float] = Field(..., description="Per-model weighting used in fusion")
    risk_distribution: RiskDistribution = Field(..., description="Final risk level distribution")
    model_agreement: ModelAgreement = Field(..., description="Distribution of multi-model agreement")
    top_suspicious_users: List[TopSuspiciousUser] = Field(..., description="Top 10 highest-risk users by mean score")

    model_config = ConfigDict(from_attributes=True)


class ModelAnalyticsResponse(BaseModel):
    """
    Root response for GET /api/v1/analytics/models.
    Contains aggregated results from all AI pipeline components.
    """
    isolation_forest: IsolationForestAnalytics
    lstm: LSTMAnalytics
    gnn: GNNAnalytics
    fusion: FusionAnalytics

    model_config = ConfigDict(from_attributes=True)
