"""Pure risk -> response mapping. No I/O, so it is trivially testable."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from backend.app.domain.iam.enums import ActionType
from backend.app.domain.iam.policy import PolicyAction, ResponsePolicy, Tier


@dataclass(frozen=True)
class PlannedAction:
    type: ActionType
    params: dict[str, Any] = field(default_factory=dict)
    rule: str = ""
    confirm: bool = False     # must be confirmed by an analyst before it runs

    @property
    def key(self) -> tuple[str, str]:
        return (self.type.value, json.dumps(self.params, sort_keys=True, default=str))


def normalise_threat(name: str) -> str:
    return " ".join((name or "").lower().split())


class PolicyEngine:
    def __init__(self, policy: ResponsePolicy) -> None:
        self.policy = policy

    def set_policy(self, policy: ResponsePolicy) -> None:
        self.policy = policy

    # -- tiers -------------------------------------------------------------
    def tier_for(self, risk: float) -> Tier:
        tiers = self.policy.tiers
        chosen = tiers[0]
        for tier in tiers:
            if risk >= tier.min_risk:
                chosen = tier
        return chosen

    def _tier_actions(self, risk: float, severity: str) -> list[PlannedAction]:
        tiers = self.policy.tiers
        active = self.tier_for(risk)
        selected = [t for t in tiers if t.min_risk <= active.min_risk] if self.policy.cumulative else [active]
        planned: list[PlannedAction] = []
        for tier in selected:
            planned.extend(self._to_planned(tier.actions, f"tier:{tier.name}"))
        override = self.policy.severity_overrides.get(str(severity).lower())
        if override:
            tier = next(t for t in tiers if t.name == override)
            planned.extend(self._to_planned(tier.actions, f"severity:{severity}->{tier.name}"))
        return planned

    @staticmethod
    def _to_planned(actions: list[PolicyAction], rule: str) -> list[PlannedAction]:
        return [PlannedAction(a.type, dict(a.params), rule, a.confirm) for a in actions]

    # -- playbooks ---------------------------------------------------------
    def playbook_for(self, threat_type: str):
        wanted = normalise_threat(threat_type)
        for name, playbook in self.policy.playbooks.items():
            if normalise_threat(name) == wanted:
                return name, playbook
        return None, None

    def evaluate(
        self,
        *,
        threat_type: str,
        severity: str,
        risk: float,
        repeat_count: int = 1,
    ) -> list[PlannedAction]:
        """Actions for one alert. `repeat_count` includes the current alert."""
        planned = self._tier_actions(risk, severity)
        name, playbook = self.playbook_for(threat_type)
        if playbook is not None and risk >= self.policy.playbook_min_risk:
            planned.extend(self._to_planned(playbook.actions, f"playbook:{name}"))
            esc = playbook.escalate
            if esc is not None and (repeat_count - 1) >= esc.lock_after_additional:
                planned.extend(self._to_planned([esc.action], f"playbook:{name}:escalation"))
        return self._dedupe(planned)

    @staticmethod
    def _dedupe(planned: list[PlannedAction]) -> list[PlannedAction]:
        seen: dict[tuple[str, str], PlannedAction] = {}
        for action in planned:
            existing = seen.get(action.key)
            if existing is None:
                seen[action.key] = action
            elif action.confirm and not existing.confirm:
                seen[action.key] = action
        # Suspension supersedes the milder session/lock actions for the same user.
        result = list(seen.values())
        if any(a.type == ActionType.SUSPEND_ACCOUNT for a in result):
            result = [a for a in result if a.type != ActionType.LOCK_ACCOUNT]
        return result
