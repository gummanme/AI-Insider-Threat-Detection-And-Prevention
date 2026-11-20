"""
Presentation layer: Analytics API route.

Exposes a read-only endpoint that returns pre-computed AI model analytics
from all pipeline components. Protected by JWT authentication consistent
with other API routes in this project.

Endpoint:
    GET /api/v1/analytics/models
"""
from fastapi import APIRouter, Depends
import structlog

from backend.app.domain.models.analytics import ModelAnalyticsResponse
from backend.app.domain.models.user import User
from backend.app.application.use_cases.analytics import GetModelAnalyticsUseCase
from backend.app.application.interfaces.analytics_repository import IAnalyticsRepository
from backend.app.presentation.api.dependencies import (
    get_current_active_user,
    require_analyst,
    get_analytics_repository,
)

logger = structlog.get_logger("app.api.v1.analytics")

router = APIRouter(prefix="", tags=["Analytics"])


@router.get(
    "/analytics/models",
    response_model=ModelAnalyticsResponse,
    summary="Get AI Model Analytics",
    description=(
        "Returns pre-computed analytics for all AI pipeline components: "
        "Isolation Forest, LSTM Autoencoder, GNN, and the Fusion Engine. "
        "Anomaly rates reflect the percentage of sessions flagged as anomalous "
        "and are NOT classification accuracy — no ground-truth labels are available."
    ),
)
async def get_model_analytics(
    current_user: User = Depends(require_analyst),
    analytics_repo: IAnalyticsRepository = Depends(get_analytics_repository),
) -> ModelAnalyticsResponse:
    """
    Retrieve aggregated AI model analytics for the Model Analytics Dashboard.

    Returns statistics for:
    - **Isolation Forest**: session-level anomaly detection
    - **LSTM Autoencoder**: sequence-based reconstruction error anomaly detection
    - **GNN (GraphSAGE)**: graph-level user-behavioural anomaly detection
    - **Fusion Engine**: weighted risk score fusion, risk distribution, model agreement
    """
    logger.info(
        "Model analytics endpoint called",
        user_id=str(current_user.id),
    )
    use_case = GetModelAnalyticsUseCase(analytics_repo)
    result = await use_case.execute()
    return result
