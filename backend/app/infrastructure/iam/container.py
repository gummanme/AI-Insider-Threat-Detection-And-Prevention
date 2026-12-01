"""Wiring for the IAM layer plus the unit-of-work used by every state-changing request."""
from __future__ import annotations

import asyncio
import contextvars
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, AsyncIterator

import structlog
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.application.iam.audit import AuditService
from backend.app.application.iam.enforcement_adapter import EnforcementAdapter
from backend.app.application.iam.policy_engine import PolicyEngine
from backend.app.application.iam.risk import RiskScorer
from backend.app.infrastructure.enforcement.mock_adapter import MockAdapter
from backend.app.infrastructure.enforcement.stub_adapters import (
    AzureAdAdapter, EdrAdapter, KeycloakAdapter, ProxyFirewallAdapter,
)
from backend.app.infrastructure.iam.policy_loader import PolicyStore
from backend.app.infrastructure.redis.stores import (
    AuthThrottle, EventBus, LastLoginStore, PendingQueue, RateLimiter, RiskStore, SessionStore, SocSessionStore,
    SocMfaChallengeStore, WsTicketStore,
)

logger = structlog.get_logger("app.iam.container")


@dataclass
class _UowState:
    session: AsyncSession
    events: list[tuple[str, dict[str, Any]]] = field(default_factory=list)


_current_uow: contextvars.ContextVar[_UowState | None] = contextvars.ContextVar("iam_uow", default=None)


def build_adapter(name: str, sessions: SessionStore) -> EnforcementAdapter:
    name = (name or "mock").lower()
    if name == "mock":
        return MockAdapter(sessions)
    registry = {"keycloak": KeycloakAdapter, "azure_ad": AzureAdAdapter, "edr": EdrAdapter, "proxy": ProxyFirewallAdapter}
    if name not in registry:
        raise ValueError(f"unknown ENFORCEMENT_ADAPTER '{name}'")
    logger.warning("enforcement adapter is a stub", adapter=name)
    return registry[name]()


class IamContainer:
    """Holds the long-lived collaborators.

    All writes go through `write()`: it serialises writers in this process (so the audit
    hash chain cannot fork), commits once, and only then publishes the queued dashboard
    events. A nested `write()` in the same task joins the outer transaction.
    """

    def __init__(self, *, session_factory: async_sessionmaker[AsyncSession], redis, policies: PolicyStore,
                 settings, adapter_name: str | None = None) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.redis = redis
        self.policies = policies
        self.sessions = SessionStore(redis)
        self.soc_sessions = SocSessionStore(redis)          # SOC operator sessions (D3.1)
        self.ws_tickets = WsTicketStore(redis)              # single-use WebSocket tickets (D3.2)
        self.mfa_challenges = SocMfaChallengeStore(redis)   # SOC operator MFA challenges (D3.3)
        self.risk_store = RiskStore(redis)
        self.last_login = LastLoginStore(redis)
        self.pending = PendingQueue(redis)
        self.rate_limiter = RateLimiter(redis)
        self.bus = EventBus(redis)
        self.auth_throttle = AuthThrottle(redis, getattr(settings, "AUTH_MAX_FAILURES", 5),
                                          getattr(settings, "AUTH_FAILURE_WINDOW_SECONDS", 900))
        rp = policies.response
        self.risk = RiskScorer(self.risk_store, rp.risk.half_life_hours, rp.risk.carry_over)
        self.policy_engine = PolicyEngine(rp)
        self.adapter = build_adapter(adapter_name or settings.ENFORCEMENT_ADAPTER, self.sessions)
        self.audit = AuditService()
        self._write_lock = asyncio.Lock()

    # ------------------------------------------------------------------ policy
    def apply_policies(self) -> None:
        rp = self.policies.response
        self.policy_engine.set_policy(rp)
        self.risk.configure(rp.risk.half_life_hours, rp.risk.carry_over)

    # --------------------------------------------------------------- unit of work
    @asynccontextmanager
    async def write(self) -> AsyncIterator[AsyncSession]:
        state = _current_uow.get()
        if state is not None:                      # nested: join the outer transaction
            yield state.session
            return
        async with self._write_lock:
            async with self.session_factory() as session:
                state = _UowState(session)
                token = _current_uow.set(state)
                failure: BaseException | None = None
                try:
                    yield session
                    await session.commit()
                except BaseException as exc:
                    if getattr(exc, "commit_on_error", False):
                        # e.g. a failed login: the audit trail of the failure must survive the 401
                        await session.commit()
                        failure = exc
                    else:
                        await session.rollback()
                        raise
                finally:
                    _current_uow.reset(token)
            events = state.events
        for event_type, payload in events:         # after commit, outside the lock
            await self.bus.publish(event_type, payload)
        if failure is not None:
            raise failure

    @asynccontextmanager
    async def read(self) -> AsyncIterator[AsyncSession]:
        state = _current_uow.get()
        if state is not None:
            yield state.session
            return
        async with self.session_factory() as session:
            yield session

    async def emit(self, event_type: str, payload: dict[str, Any]) -> None:
        """Queue a dashboard event; it is published once the surrounding write commits."""
        state = _current_uow.get()
        if state is not None:
            state.events.append((event_type, payload))
        else:
            await self.bus.publish(event_type, payload)
