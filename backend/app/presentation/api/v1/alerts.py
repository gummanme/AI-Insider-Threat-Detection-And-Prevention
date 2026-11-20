from typing import Optional
from fastapi import APIRouter, Depends, Query, HTTPException, status
import structlog

from backend.app.domain.models.user import User
from backend.app.domain.models.alert import (
    AlertBaseResponse,
    AlertContextResponse,
    AlertExplanationResponse,
    PaginatedAlertsResponse
)
from backend.app.application.use_cases.alerts import (
    GetAlertsUseCase,
    GetAlertContextUseCase,
    GetAlertExplanationUseCase
)
from backend.app.presentation.api.dependencies import (
    get_current_active_user,
    require_analyst,
    get_alert_repository
)
from backend.app.application.interfaces.alert_repository import IAlertRepository

logger = structlog.get_logger("app.api.v1.alerts")

router = APIRouter(prefix="", tags=["Alerts"])

@router.get("/alerts", response_model=PaginatedAlertsResponse)
async def get_alerts(
    page: int = Query(1, ge=1, description="Page number"),
    page_size: int = Query(50, ge=1, le=1000, description="Items per page"),
    risk_level: Optional[str] = Query(None, description="Filter by risk category (e.g. HIGH, CRITICAL)"),
    min_risk_score: Optional[float] = Query(None, ge=0.0, le=1.0, description="Minimum risk score (0-1)"),
    user: Optional[str] = Query(None, description="Filter by exact User ID"),
    pc: Optional[str] = Query(None, description="Filter by exact PC ID"),
    flag_count: Optional[int] = Query(None, ge=0, le=3, description="Filter by exact number of flagging models"),
    current_user: User = Depends(require_analyst),
    alert_repo: IAlertRepository = Depends(get_alert_repository)
):
    """
    Retrieve paginated alert sessions with optional filtering.
    Always sorted by highest risk first.
    """
    use_case = GetAlertsUseCase(alert_repo)
    result = await use_case.execute(
        page=page,
        page_size=page_size,
        risk_level=risk_level,
        min_risk_score=min_risk_score,
        user=user,
        pc=pc,
        flag_count=flag_count
    )
    return result


@router.get("/alerts/{session_id}", response_model=AlertContextResponse)
async def get_alert_context(
    session_id: str,
    current_user: User = Depends(require_analyst),
    alert_repo: IAlertRepository = Depends(get_alert_repository)
):
    """
    Retrieve full alert context for a specific session ID, fusing risk, SHAP, and GraphRAG datasets.
    """
    use_case = GetAlertContextUseCase(alert_repo)
    result = await use_case.execute(session_id)
    if not result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert/Session not found")
    return result


@router.get("/alerts/{session_id}/explanation", response_model=AlertExplanationResponse)
async def get_alert_explanation(
    session_id: str,
    current_user: User = Depends(require_analyst),
    alert_repo: IAlertRepository = Depends(get_alert_repository)
):
    """
    Retrieve the synthesized grounded explanation for a high-risk alert.
    """
    use_case = GetAlertExplanationUseCase(alert_repo)
    result = await use_case.execute(session_id)
    if not result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert/Session not found or no explanation available")
    return result
