from abc import ABC, abstractmethod
from typing import Optional, Tuple, List

from backend.app.domain.models.alert import (
    AlertBaseResponse,
    AlertContextResponse,
    AlertExplanationResponse
)

class IAlertRepository(ABC):
    """
    Interface for the Alert Repository which merges risk, SHAP, and GraphRAG datasets.
    """

    @abstractmethod
    async def get_alerts(
        self,
        page: int = 1,
        page_size: int = 50,
        risk_level: Optional[str] = None,
        min_risk_score: Optional[float] = None,
        user: Optional[str] = None,
        pc: Optional[str] = None,
        flag_count: Optional[int] = None
    ) -> Tuple[List[AlertBaseResponse], int]:
        """
        Retrieves a paginated list of base alerts matching the filters.
        Returns a tuple of (items, total_count).
        """
        pass

    @abstractmethod
    async def get_alert_context(self, session_id: str) -> Optional[AlertContextResponse]:
        """
        Retrieves the complete fused context for a specific alert session.
        """
        pass

    @abstractmethod
    async def get_alert_explanation(self, session_id: str) -> Optional[AlertExplanationResponse]:
        """
        Retrieves the pre-generated explanation and context summary for a specific alert session.
        """
        pass
