"""Reconstruct risk history for alerts stored before Phase C4. Dry run by default; additive only.

    python scripts/backfill_risk_history.py --local            # dry run: report, write nothing
    python scripts/backfill_risk_history.py --local --apply    # insert source='backfill' rows

Each stored alert recorded the user's risk right after it (`soc_alerts.user_risk_after`). For every employee, in alert
order, `risk_after` is that value and `risk_before` is the previous value decayed to this alert's time with the
configured half-life (the same formula as application/iam/risk.py). The first alert of a user has an unknown
`risk_before` (earlier history was not kept). Consistency check: where `before` is known, combine(before, alert risk)
should equal the stored after; mismatches mean the risk was changed in between (e.g. a false positive or a reset)
and are reported, not hidden. Test-generated alerts are included but flagged is_test (they really changed risk).
Alerts that already have a history row are skipped. Nothing else is modified.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402

from backend.app.application.iam.risk import combine, decay  # noqa: E402
from backend.app.application.risk_history import record  # noqa: E402
from backend.app.config import settings  # noqa: E402
from backend.app.domain.detection.test_data import is_test_alert  # noqa: E402
from backend.app.infrastructure.iam.db_models import RiskHistory, SocAlert  # noqa: E402
from backend.app.infrastructure.iam.policy_loader import PolicyStore  # noqa: E402


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--local", action="store_true")
    ap.add_argument("--apply", action="store_true")
    a = ap.parse_args()
    rp = PolicyStore(settings.RESPONSE_POLICY_PATH, settings.AUTHZ_POLICY_PATH).response
    half_life, carry = rp.risk.half_life_hours, rp.risk.carry_over
    url = settings.DATABASE_URL.replace("@postgres:", "@localhost:") if a.local else settings.DATABASE_URL
    engine = create_async_engine(url)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as s:
        alerts = (await s.execute(select(SocAlert).order_by(SocAlert.user_id, SocAlert.ts, SocAlert.id))).scalars().all()
        done = set((await s.execute(select(RiskHistory.alert_id).where(RiskHistory.cause == "alert"))).scalars().all())

    by_user: dict[str, list[SocAlert]] = defaultdict(list)
    for x in alerts:
        by_user[x.user_id].append(x)
    plan, mismatches = [], []
    for user, xs in by_user.items():
        prev_after, anchor = None, None
        for x in xs:
            before = None
            if prev_after is not None:
                before = round(decay(prev_after, (x.ts - anchor).total_seconds(), half_life), 2)
                expect = round(combine(before, max(0.0, min(100.0, float(x.risk_score))), carry), 2)
                if abs(expect - float(x.user_risk_after)) > 0.05:
                    mismatches.append((x.id, user, before, float(x.risk_score), expect, float(x.user_risk_after)))
            if x.id not in done:
                plan.append((x, before))
            prev_after = float(x.user_risk_after)
            anchor = x.ts if anchor is None else max(anchor, x.ts)
    n_test = sum(is_test_alert(x.id, x.model, x.ext_id) for x, _ in plan)
    print(f"alerts {len(alerts)}, already in history {len(done)}, to backfill {len(plan)} "
          f"({n_test} from test-generated alerts, flagged is_test), users {len(by_user)}")
    print(f"first-alert rows with unknown risk_before: {sum(b is None for _, b in plan)}")
    print(f"consistency: {len(mismatches)} alert(s) where decayed history + alert does not reproduce the stored risk")
    for m in mismatches[:10]:
        print(f"  alert {m[0]} {m[1]}: before {m[2]} + alert {m[3]} -> expected {m[4]}, stored {m[5]}")
    if not a.apply:
        print("DRY RUN: nothing written")
        await engine.dispose()
        return
    async with factory() as s:
        for x, before in plan:
            await record(s, user_id=x.user_id, ts=x.ts, before=before, after=float(x.user_risk_after), cause="alert",
                         alert=x, source="backfill")
        await s.commit()
    print(f"APPLIED: {len(plan)} risk_history rows inserted (source='backfill')")
    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
