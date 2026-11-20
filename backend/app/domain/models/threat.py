from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field


class ThreatSessionResponse(BaseModel):
    session_id: str = Field(..., description="Unique identifier for the session")
    user: str = Field(..., description="User ID associated with the session")
    pc: str = Field(..., description="PC ID accessed during the session")
    final_risk_score: float = Field(..., description="Calculated final risk score (0-1)")
    risk_level: str = Field(..., description="Categorical risk level (LOW, MEDIUM, HIGH, CRITICAL)")
    flag_count: int = Field(..., description="Number of models that flagged this session (0-3)")
    if_flag: bool = Field(..., description="Whether Isolation Forest flagged this session")
    lstm_flag: bool = Field(..., description="Whether LSTM flagged this session")
    gnn_flag: bool = Field(..., description="Whether GNN flagged this session")
    
    model_config = ConfigDict(from_attributes=True)


class PaginatedThreatsResponse(BaseModel):
    items: List[ThreatSessionResponse] = Field(..., description="List of threat sessions")
    total: int = Field(..., description="Total number of items matching the query")
    page: int = Field(..., description="Current page number")
    page_size: int = Field(..., description="Number of items per page")
    total_pages: int = Field(..., description="Total number of pages")


class ThreatUserAggregationResponse(BaseModel):
    user: str = Field(..., description="User ID")
    session_count: int = Field(..., description="Total number of sessions for this user")
    high_critical_count: int = Field(..., description="Number of sessions flagged as HIGH or CRITICAL")
    mean_risk: float = Field(..., description="Average final risk score across all sessions")
    max_risk: float = Field(..., description="Highest final risk score recorded")
    avg_model_agreement: float = Field(..., description="Average number of models agreeing on an anomaly per session")
    
    model_config = ConfigDict(from_attributes=True)
