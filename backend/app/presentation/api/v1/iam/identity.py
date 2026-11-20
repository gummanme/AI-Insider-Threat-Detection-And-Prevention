"""Identity directory API for the SOC console. Mounted at /api/v1/soc/iam. Analyst role or above."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from backend.app.application.iam import identity
from backend.app.domain.iam.entities import Operator
from backend.app.infrastructure.iam.runtime import IamRuntime
from backend.app.presentation.api.v1.iam.deps import analyst, get_runtime

router = APIRouter(prefix="/soc/iam", tags=["SOC identity"])


@router.get("/summary")
async def summary(op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        return await identity.summary(s)


@router.get("/employees")
async def employees(q: str = "", unit: str = "", state: str = "",
                    sort: str = Query("name", pattern="^(name|id|last_login|logins|risk|devices)$"),
                    limit: int = Query(50, le=200), offset: int = 0,
                    op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    """Employee directory: id, role, account state, first/last login timestamps, device count, risk."""
    async with rt.container.read() as s:
        return await identity.list_employees(s, rt, q=q, unit=unit, state=state, sort=sort, limit=limit, offset=offset)


@router.get("/employees/{user_id}")
async def employee(user_id: str, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    """Full profile: identity, authentication, authorisation, devices, connections, login history."""
    async with rt.container.read() as s:
        return await identity.employee_profile(s, rt, user_id)


@router.get("/employees/{user_id}/logins")
async def employee_logins(user_id: str, limit: int = Query(25, le=200), before_id: int | None = None,
                          op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    async with rt.container.read() as s:
        return await identity.login_history(s, user_id, limit, before_id)


@router.get("/devices/{device_id}")
async def device(device_id: str, op: Operator = Depends(analyst), rt: IamRuntime = Depends(get_runtime)):
    """Who has logged on to this device, and when."""
    async with rt.container.read() as s:
        return await identity.device_detail(s, device_id)
