import math
from typing import Optional
from backend.app.application.interfaces.threat_repository import IThreatRepository
from backend.app.domain.models.threat import (
    ThreatSessionResponse,
    ThreatUserAggregationResponse,
    PaginatedThreatsResponse
)


class GetThreatsUseCase:
    def __init__(self, repository: IThreatRepository):
        self.repository = repository

    async def execute(
        self,
        page: int = 1,
        page_size: int = 50,
        risk_level: Optional[str] = None,
        user: Optional[str] = None,
        pc: Optional[str] = None,
        min_risk_score: Optional[float] = None,
        sort_by: str = "final_risk_score",
        sort_desc: bool = True
    ) -> PaginatedThreatsResponse:
        
        # Validation
        if page < 1:
            page = 1
        if page_size < 1 or page_size > 1000:
            page_size = 50
            
        items, total = await self.repository.get_threats(
            page=page,
            page_size=page_size,
            risk_level=risk_level,
            user=user,
            pc=pc,
            min_risk_score=min_risk_score,
            sort_by=sort_by,
            sort_desc=sort_desc
        )
        
        total_pages = math.ceil(total / page_size) if total > 0 else 0
        
        return PaginatedThreatsResponse(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            total_pages=total_pages
        )


class GetSessionThreatUseCase:
    def __init__(self, repository: IThreatRepository):
        self.repository = repository

    async def execute(self, session_id: str) -> Optional[ThreatSessionResponse]:
        return await self.repository.get_session(session_id)


class GetUserRiskAggregationUseCase:
    def __init__(self, repository: IThreatRepository):
        self.repository = repository

    async def execute(self, user_id: str) -> Optional[ThreatUserAggregationResponse]:
        return await self.repository.get_user_aggregation(user_id)
