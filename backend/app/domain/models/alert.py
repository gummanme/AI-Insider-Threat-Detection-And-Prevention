from typing import List, Optional, Dict, Any
from pydantic import BaseModel, ConfigDict, Field


class AlertBaseResponse(BaseModel):
    alert_id: str = Field(..., description="Unique identifier for the alert (same as session_id)")
    session_id: str = Field(..., description="Session ID")
    user: str = Field(..., description="User ID")
    pc: str = Field(..., description="PC ID")
    final_risk_score: float = Field(..., description="Calculated final risk score (0-1)")
    risk_level: str = Field(..., description="Categorical risk level (LOW, MEDIUM, HIGH, CRITICAL)")
    flag_count: int = Field(..., description="Number of models that flagged this session")
    if_flag: bool = Field(..., description="Whether Isolation Forest flagged this session")
    lstm_flag: bool = Field(..., description="Whether LSTM flagged this session")
    gnn_flag: bool = Field(..., description="Whether GNN flagged this session")
    timestamp: Optional[str] = Field(None, description="Timestamp of the alert/session if available")
    
    model_config = ConfigDict(from_attributes=True)


class PaginatedAlertsResponse(BaseModel):
    items: List[AlertBaseResponse] = Field(..., description="List of alerts")
    total: int = Field(..., description="Total number of alerts matching the query")
    page: int = Field(..., description="Current page number")
    page_size: int = Field(..., description="Number of items per page")
    total_pages: int = Field(..., description="Total number of pages")


class ModelScores(BaseModel):
    final_risk_score: float
    if_score: float
    lstm_score: float
    gnn_score: float
    flag_count: int


class ShapFeature(BaseModel):
    feature: str
    feature_value: float
    contribution: float
    direction: str


class ShapEvidence(BaseModel):
    top_features: List[ShapFeature]


class GraphRelationships(BaseModel):
    user_historical_pcs: Optional[int] = None
    pc_historical_users: Optional[int] = None


class GraphEvidence(BaseModel):
    relationships: Optional[GraphRelationships] = None


class BehavioralEvidence(BaseModel):
    session_event_count: Optional[int] = None


class AlertContextResponse(BaseModel):
    session_id: str
    user: str
    pc: str
    model_scores: ModelScores
    shap_evidence: ShapEvidence
    graph_evidence: GraphEvidence
    behavioral_evidence: BehavioralEvidence
    
    model_config = ConfigDict(from_attributes=True)


class AlertExplanationResponse(BaseModel):
    session_id: str
    risk_level: str
    final_risk_score: float
    model_agreement: int
    top_shap_features: List[str]
    graph_context: Optional[Dict[str, Any]] = None
    grounded_explanation: str
    
    model_config = ConfigDict(from_attributes=True)
