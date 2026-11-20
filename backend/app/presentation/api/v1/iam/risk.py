"""Risk history API (Phase C4). Mounted at /api/v1/soc/risk; SOC analysts and above. Read-only."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from backend.app.application.risk_history import user_history
from backend.app.domain.iam.entities import NotFound, Operator
from backend.app.infrastructure.iam.db_models import OrgUser
from backend.app.infrastructure.iam.runtime import IamRuntime
from backend.app.presentation.api.v1.iam.deps import analyst, get_runtime

router = APIRouter(prefix="/soc/risk", tags=["SOC risk history"])


@router.get("/{user_id}/history")
async def risk_history(user_id: str, include_test: bool = True, limit: int = Query(200, ge=1, le=2000),
                       op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    """Each change of the employee's rolling risk (cause, alert, before/after) plus the current decayed value."""
    async with rt.container.read() as s:
        if await s.get(OrgUser, user_id) is None:
            raise NotFound(f"Unknown user {user_id}")
        return await user_history(s, rt.container.risk, user_id, include_test=include_test, limit=limit)
