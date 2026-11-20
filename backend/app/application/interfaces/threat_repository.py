from abc import ABC, abstractmethod
from typing import Optional, Tuple, List

from backend.app.domain.models.threat import (
    ThreatSessionResponse,
    ThreatUserAggregationResponse
)

class IThreatRepository(ABC):
    """
    Interface for the Threat Repository which reads from the processed ML outputs (Parquet).
    """

    @abstractmethod
    async def get_threats(
        self,
        page: int = 1,
        page_size: int = 50,
        risk_level: Optional[str] = None,
        user: Optional[str] = None,
        pc: Optional[str] = None,
        min_risk_score: Optional[float] = None,
        sort_by: str = "final_risk_score",
        sort_desc: bool = True
    ) -> Tuple[List[ThreatSessionResponse], int]:
        """
        Retrieves a paginated list of threat sessions matching the filters.
        Returns a tuple of (items, total_count).
        """
        pass

    @abstractmethod
    async def get_session(self, session_id: str) -> Optional[ThreatSessionResponse]:
        """
        Retrieves a specific session by ID.
        """
        pass

    @abstractmethod
    async def get_user_aggregation(self, user_id: str) -> Optional[ThreatUserAggregationResponse]:
        """
        Retrieves aggregated risk information for a specific user.
        """
        pass
