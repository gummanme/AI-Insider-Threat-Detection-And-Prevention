"""Group alerts that existed before Phase C3 into incidents. Dry run by default; additive only.

    python scripts/backfill_incidents.py --local            # dry run: shows the grouping, writes nothing
    python scripts/backfill_incidents.py --local --apply    # creates incidents for those alerts

Uses the same IncidentService as live ingestion, in alert-time order, so the result equals what live grouping would
have produced. Test-generated alerts (backend/app/domain/detection/test_data.py) are skipped, exactly as live.
Alerts already in an incident are skipped (safe to re-run). Existing alerts, actions, risk and audit entries are not
modified; the audit log only gains the incident.* entries.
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

from backend.app.application.incidents import IncidentService  # noqa: E402
from backend.app.config import settings  # noqa: E402
from backend.app.domain.detection.test_data import is_test_alert  # noqa: E402
from backend.app.infrastructure.iam.db_models import IncidentAlert, SocAlert  # noqa: E402


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--local", action="store_true")
    ap.add_argument("--apply", action="store_true")
    a = ap.parse_args()
    url = settings.DATABASE_URL.replace("@postgres:", "@localhost:") if a.local else settings.DATABASE_URL
    engine = create_async_engine(url)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as s:
        alerts = (await s.execute(select(SocAlert).order_by(SocAlert.ts, SocAlert.id))).scalars().all()
        grouped = set((await s.execute(select(IncidentAlert.alert_id))).scalars().all())
    test = [x for x in alerts if is_test_alert(x.id, x.model, x.ext_id)]
    todo = [x for x in alerts if x not in test and x.id not in grouped]
    print(f"alerts {len(alerts)}: test-generated (skipped) {len(test)}, already grouped {len(grouped)}, to group {len(todo)}")

    if not a.apply:
        # simulate the grouping rule without writing
        w = settings.INCIDENT_GROUP_WINDOW_HOURS
        groups: dict[str, list[list[SocAlert]]] = defaultdict(list)
        for x in todo:
            g = groups[x.user_id]
            if g and (x.ts - g[-1][-1].ts).total_seconds() <= w * 3600:
                g[-1].append(x)
            else:
                g.append([x])
        n = sum(len(v) for v in groups.values())
        print(f"DRY RUN: would create {n} incident(s):")
        for user, gs in sorted(groups.items()):
            for g in gs:
                print(f"  {user}: alerts {[x.id for x in g]}  {g[0].ts:%Y-%m-%d %H:%M} .. {g[-1].ts:%Y-%m-%d %H:%M}  "
                      f"max risk {max(x.risk_score for x in g):.1f}")
        await engine.dispose()
        return

    import redis.asyncio as aioredis
    from backend.app.infrastructure.iam.container import IamContainer
    from backend.app.infrastructure.iam.policy_loader import PolicyStore
    rurl = settings.REDIS_URL.replace("redis://redis:", "redis://localhost:") if a.local else settings.REDIS_URL
    redis = aioredis.from_url(rurl)
    container = IamContainer(session_factory=factory, redis=redis,
                             policies=PolicyStore(settings.RESPONSE_POLICY_PATH, settings.AUTHZ_POLICY_PATH),
                             settings=settings)
    svc = IncidentService(container)
    created = set()
    for x in todo:
        async with container.write() as s:
            alert = await s.get(SocAlert, x.id)
            inc = await svc.attach_alert(s, alert)
            if inc is not None:
                created.add(inc.id)
    print(f"APPLIED: {len(todo)} alert(s) grouped into {len(created)} incident(s): {sorted(created)}")
    await redis.aclose()
    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
