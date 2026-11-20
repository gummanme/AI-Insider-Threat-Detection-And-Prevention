"""Which SOC alerts are test-generated (historical test data), so they never enter model comparisons or summaries.

The records are kept in the database (clean-up is a separate, owner-approved step); this module only classifies them.
Sources: eval/soc_latency.py (model 'soc_latency'), eval/soc_e2e.py ('soc_e2e'), the 2026-11-20 audit probe
('audit_probe') and the 2026-11-20 audit browser test that produced portal alert 181 for IEB0153.
"""
from __future__ import annotations

# Unit-test fixtures (model "pytest") stand in for genuine alerts inside the test-suite, so they are not listed here.
TEST_ALERT_MODELS: frozenset[str] = frozenset({"soc_latency", "soc_e2e", "audit_probe"})
TEST_ALERT_EXT_ID_PREFIXES: tuple[str, ...] = ("lat-", "e2e-", "audit-probe-")
# Individually identified test alerts that use a production model label (alert id -> reason).
TEST_ALERT_IDS: dict[int, str] = {181: "2026-11-20 audit browser test (IEB0153, five downloads)"}
# Shadow rows from these sources are excluded from validation (only 'cert_replay' is evidence).
VALIDATION_SOURCES: frozenset[str] = frozenset({"cert_replay"})


def is_test_alert(alert_id: int | None, model: str | None, ext_id: str | None) -> bool:
    if alert_id is not None and alert_id in TEST_ALERT_IDS:
        return True
    if (model or "") in TEST_ALERT_MODELS:
        return True
    return bool(ext_id) and str(ext_id).startswith(TEST_ALERT_EXT_ID_PREFIXES)
