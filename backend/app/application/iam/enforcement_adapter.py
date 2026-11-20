"""Enforcement adapter port.

The prevention layer decides *what* to do; an adapter *does* it against a concrete system
(identity provider, EDR, proxy/firewall). Every `apply` returns the previous state so the
same adapter can `revert` it. Swap implementations with ENFORCEMENT_ADAPTER.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.domain.iam.enums import ActionType


@dataclass
class EnforcementContext:
    """Per-call context. `session` is only used by the mock adapter (state in the DB)."""
    session: AsyncSession
    action_id: int
    user_id: str
    params: dict[str, Any]


@dataclass
class AdapterResult:
    previous_state: dict[str, Any]
    detail: dict[str, Any]


class EnforcementAdapter(ABC):
    name = "abstract"

    @abstractmethod
    async def apply(self, action_type: ActionType, ctx: EnforcementContext) -> AdapterResult:
        """Perform the action. Must be idempotent."""

    @abstractmethod
    async def revert(self, action_type: ActionType, ctx: EnforcementContext, previous_state: dict[str, Any]) -> dict[str, Any]:
        """Undo the action using the state captured by `apply`."""
