import math
from typing import Optional
from backend.app.application.interfaces.alert_repository import IAlertRepository
from backend.app.domain.models.alert import (
    AlertBaseResponse,
    AlertContextResponse,
    AlertExplanationResponse,
    PaginatedAlertsResponse
)


class GetAlertsUseCase:
    def __init__(self, repository: IAlertRepository):
        self.repository = repository

    async def execute(
        self,
        page: int = 1,
        page_size: int = 50,
        risk_level: Optional[str] = None,
        min_risk_score: Optional[float] = None,
        user: Optional[str] = None,
        pc: Optional[str] = None,
        flag_count: Optional[int] = None
    ) -> PaginatedAlertsResponse:
        
        if page < 1:
            page = 1
        if page_size < 1 or page_size > 1000:
            page_size = 50
            
        items, total = await self.repository.get_alerts(
            page=page,
            page_size=page_size,
            risk_level=risk_level,
            min_risk_score=min_risk_score,
            user=user,
            pc=pc,
            flag_count=flag_count
        )
        
        total_pages = math.ceil(total / page_size) if total > 0 else 0
        
        return PaginatedAlertsResponse(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            total_pages=total_pages
        )


class GetAlertContextUseCase:
    def __init__(self, repository: IAlertRepository):
        self.repository = repository

    async def execute(self, session_id: str) -> Optional[AlertContextResponse]:
        return await self.repository.get_alert_context(session_id)


class GetAlertExplanationUseCase:
    def __init__(self, repository: IAlertRepository):
        self.repository = repository

    async def execute(self, session_id: str) -> Optional[AlertExplanationResponse]:
        return await self.repository.get_alert_explanation(session_id)
