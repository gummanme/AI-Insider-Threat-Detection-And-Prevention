"""
Use case: Get Model Analytics.

Application-layer orchestration only — no business logic here.
The use case retrieves pre-computed analytics from the repository
and returns the domain model directly to the presentation layer.
"""
import structlog

from backend.app.application.interfaces.analytics_repository import IAnalyticsRepository
from backend.app.domain.models.analytics import ModelAnalyticsResponse

logger = structlog.get_logger("app.use_cases.analytics")


class GetModelAnalyticsUseCase:
    """
    Returns aggregated AI model analytics for all pipeline components.
    Data is read-only and sourced from pre-computed metric files.
    """

    def __init__(self, repository: IAnalyticsRepository) -> None:
        self.repository = repository

    async def execute(self) -> ModelAnalyticsResponse:
        """
        Execute the use case: fetch model analytics from the repository.

        Returns:
            ModelAnalyticsResponse containing Isolation Forest, LSTM,
            GNN, and Fusion Engine analytics.
        """
        logger.info("Executing GetModelAnalyticsUseCase")
        result = await self.repository.get_model_analytics()
        logger.info(
            "Model analytics fetched successfully",
            if_anomalies=result.isolation_forest.anomaly_sessions,
            lstm_anomalies=result.lstm.anomaly_sessions,
            gnn_anomalies=result.gnn.anomalous_users,
        )
        return result
