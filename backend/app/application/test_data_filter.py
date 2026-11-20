"""SQL forms of the test-data rules in domain/detection/test_data.py (Phase D1).

Read models (stats, alert lists, action lists, overview) exclude test-generated alerts by default, so no SOC screen
can show historical test traffic as if it were real activity. The records themselves are kept.
"""
from __future__ import annotations

from sqlalchemy import and_, not_, or_, select

from backend.app.domain.detection.test_data import TEST_ALERT_EXT_ID_PREFIXES, TEST_ALERT_IDS, TEST_ALERT_MODELS
from backend.app.infrastructure.iam.db_models import EnforcementAction, SocAlert


def genuine_alert_clause():
    """True for alerts that are NOT test-generated (NULL-safe)."""
    conds = [or_(SocAlert.model.is_(None), SocAlert.model.notin_(sorted(TEST_ALERT_MODELS)))]
    for prefix in TEST_ALERT_EXT_ID_PREFIXES:
        conds.append(or_(SocAlert.ext_id.is_(None), not_(SocAlert.ext_id.like(prefix + "%"))))
    if TEST_ALERT_IDS:
        conds.append(SocAlert.id.notin_(sorted(TEST_ALERT_IDS)))
    return and_(*conds)


def test_alert_ids_subquery():
    return select(SocAlert.id).where(not_(genuine_alert_clause()))


def genuine_action_clause():
    """Actions that are manual (no alert) or belong to a genuine alert."""
    return or_(EnforcementAction.alert_id.is_(None), EnforcementAction.alert_id.notin_(test_alert_ids_subquery()))
