"""Stubs for real enforcement targets. They document the integration point and fail loudly
until implemented, so a mis-configured deployment can never silently skip enforcement."""
from __future__ import annotations

from typing import Any

from backend.app.application.iam.enforcement_adapter import (
    AdapterResult, EnforcementAdapter, EnforcementContext,
)
from backend.app.domain.iam.enums import ActionType


class _NotImplementedAdapter(EnforcementAdapter):
    target = ""
    hint = ""

    async def apply(self, action_type: ActionType, ctx: EnforcementContext) -> AdapterResult:
        raise NotImplementedError(f"{self.name} adapter is a stub. {self.hint}")

    async def revert(self, action_type: ActionType, ctx: EnforcementContext, previous_state: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError(f"{self.name} adapter is a stub. {self.hint}")


class KeycloakAdapter(_NotImplementedAdapter):
    name = "keycloak"
    hint = ("Map terminate_sessions -> POST /admin/realms/{realm}/users/{id}/logout, "
            "suspend_account -> PUT user enabled=false, force_mfa -> add CONFIGURE_TOTP required action.")


class AzureAdAdapter(_NotImplementedAdapter):
    name = "azure_ad"
    hint = ("Map terminate_sessions -> Graph POST /users/{id}/revokeSignInSessions, "
            "suspend_account -> PATCH accountEnabled=false, force_mfa -> reset authentication methods.")


class EdrAdapter(_NotImplementedAdapter):
    name = "edr"
    hint = "Map block_device -> EDR network-isolation API (e.g. CrowdStrike contain / Defender isolate)."


class ProxyFirewallAdapter(_NotImplementedAdapter):
    name = "proxy"
    hint = "Map block_category(cloud_upload|download) -> proxy category policy for the user's group."
