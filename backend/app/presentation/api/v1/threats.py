from typing import Optional
from fastapi import APIRouter, Depends, Query, HTTPException, status
import structlog

from backend.app.domain.models.user import User
from backend.app.domain.models.threat import (
    ThreatSessionResponse,
    ThreatUserAggregationResponse,
    PaginatedThreatsResponse
)
from backend.app.application.use_cases.threats import (
    GetThreatsUseCase,
    GetSessionThreatUseCase,
    GetUserRiskAggregationUseCase
)
from backend.app.presentation.api.dependencies import (
    get_current_active_user,
    require_analyst,
    get_threat_repository
)
from backend.app.application.interfaces.threat_repository import IThreatRepository

logger = structlog.get_logger("app.api.v1.threats")

router = APIRouter(prefix="", tags=["Threats"])

@router.get("/threats", response_model=PaginatedThreatsResponse)
async def get_threats(
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(50, ge=1, le=1000, description="Items per page"),
    risk_level: Optional[str] = Query(None, description="Filter by risk category (e.g. HIGH, CRITICAL)"),
    user: Optional[str] = Query(None, description="Filter by exact User ID"),
    pc: Optional[str] = Query(None, description="Filter by exact PC ID"),
    min_risk_score: Optional[float] = Query(None, ge=0.0, le=1.0, description="Minimum risk score (0-1)"),
    sort_by: str = Query("final_risk_score", description="Field to sort by"),
    sort_desc: bool = Query(True, description="Sort in descending order"),
    current_user: User = Depends(require_analyst),
    threat_repo: IThreatRepository = Depends(get_threat_repository)
):
    """
    Retrieve paginated threat sessions with optional filtering and sorting.
    """
    use_case = GetThreatsUseCase(threat_repo)
    result = await use_case.execute(
        page=page,
        page_size=page_size,
        risk_level=risk_level,
        user=user,
        pc=pc,
        min_risk_score=min_risk_score,
        sort_by=sort_by,
        sort_desc=sort_desc
    )
    return result


@router.get("/threats/{session_id}", response_model=ThreatSessionResponse)
async def get_session_threat(
    session_id: str,
    current_user: User = Depends(require_analyst),
    threat_repo: IThreatRepository = Depends(get_threat_repository)
):
    """
    Retrieve full threat and risk information for a specific session ID.
    """
    use_case = GetSessionThreatUseCase(threat_repo)
    result = await use_case.execute(session_id)
    if not result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    return result


@router.get("/users/{user_id}/risk", response_model=ThreatUserAggregationResponse)
async def get_user_risk_aggregation(
    user_id: str,
    current_user: User = Depends(require_analyst),
    threat_repo: IThreatRepository = Depends(get_threat_repository)
):
    """
    Retrieve aggregated risk statistics and anomalies for a specific user ID.
    """
    use_case = GetUserRiskAggregationUseCase(threat_repo)
    result = await use_case.execute(user_id)
    if not result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found or has no recorded sessions")
    return result
