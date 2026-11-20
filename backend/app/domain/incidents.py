"""Incident lifecycle rules (Phase C3). Pure: no I/O.

An incident groups one employee's related SOC alerts so analysts triage a case, not a stream of rows.

States:  open -> acknowledged -> investigating -> resolved -> closed
         (open/acknowledged may go straight to resolved; resolved/closed can be reopened to investigating)
Resolving needs a resolution; closing and reopening a closed incident need a SOC lead.
Incidents never change user risk or run enforcement; those stay explicit analyst actions on alerts.
"""
from __future__ import annotations

from enum import StrEnum


class IncidentStatus(StrEnum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    CLOSED = "closed"


class Resolution(StrEnum):
    TRUE_POSITIVE = "true_positive"        # malicious or policy-violating activity confirmed
    FALSE_POSITIVE = "false_positive"      # the detection was wrong
    BENIGN = "benign"                      # unusual but legitimate (e.g. approved after-hours work)
    DUPLICATE = "duplicate"                # covered by another incident
    INCONCLUSIVE = "inconclusive"          # not enough evidence either way


ACTIVE = frozenset({IncidentStatus.OPEN, IncidentStatus.ACKNOWLEDGED, IncidentStatus.INVESTIGATING})

# Phase D2: what resolving an incident does to its OPEN alerts (alert status, feedback label for the model).
# Risk scores and enforcement actions are never changed by a resolution.
RESOLUTION_EFFECTS: dict[Resolution, tuple[str | None, str | None]] = {
    Resolution.TRUE_POSITIVE: ("contained", None),
    Resolution.FALSE_POSITIVE: ("dismissed", "false_positive"),
    Resolution.BENIGN: ("dismissed", "benign"),
    Resolution.DUPLICATE: ("dismissed", None),
    Resolution.INCONCLUSIVE: (None, None),
}

TRANSITIONS: dict[IncidentStatus, frozenset[IncidentStatus]] = {
    IncidentStatus.OPEN: frozenset({IncidentStatus.ACKNOWLEDGED, IncidentStatus.INVESTIGATING, IncidentStatus.RESOLVED}),
    IncidentStatus.ACKNOWLEDGED: frozenset({IncidentStatus.INVESTIGATING, IncidentStatus.RESOLVED}),
    IncidentStatus.INVESTIGATING: frozenset({IncidentStatus.RESOLVED}),
    IncidentStatus.RESOLVED: frozenset({IncidentStatus.CLOSED, IncidentStatus.INVESTIGATING}),
    IncidentStatus.CLOSED: frozenset({IncidentStatus.INVESTIGATING}),
}

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def can_transition(current: str, target: str) -> bool:
    try:
        return IncidentStatus(target) in TRANSITIONS[IncidentStatus(current)]
    except ValueError:
        return False


def max_severity(a: str | None, b: str | None) -> str:
    return max((a or "low", b or "low"), key=lambda s: SEVERITY_RANK.get(s, 0))


def title_for(threat_types: list[str]) -> str:
    uniq = list(dict.fromkeys(t for t in threat_types if t))
    if not uniq:
        return "Unclassified activity"
    return uniq[0] if len(uniq) == 1 else f"{uniq[0]} (+{len(uniq) - 1} more type{'s' if len(uniq) > 2 else ''})"
