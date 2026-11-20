"""Reset the IAM demo state so a replay starts clean.

    python scripts/reset_iam_demo.py --yes

Deletes alerts, actions, access events, restrictions, authz decisions, false-positive feedback, JIT grants and
the audit log; resets employee account state/risk and device flags; flushes the IAM keys in Redis.
Keeps the seeded identities, baselines, devices and SOC operators. Not for production data.
On PostgreSQL the audit table is append-only, so the delete-protection trigger is switched off for the reset only.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import text, update  # noqa: E402
from sqlalchemy.ext.asyncio import create_async_engine  # noqa: E402

from backend.app.config import settings  # noqa: E402

TABLES = ["action_approvals", "enforcement_actions", "user_restrictions", "access_events", "authz_decisions",
          "fp_feedback", "org_user_roles", "soc_alerts"]


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--yes", action="store_true", help="confirm that demo data may be deleted")
    args = ap.parse_args()
    if not args.yes:
        sys.exit("Refusing to run without --yes.")
    if settings.ENV.lower() in ("production", "prod"):
        sys.exit("Refusing to run with ENV=production.")

    engine = create_async_engine(settings.DATABASE_URL)
    pg = engine.dialect.name == "postgresql"
    async with engine.begin() as conn:
        for t in TABLES:
            await conn.execute(text(f"DELETE FROM {t}"))
        if pg:
            await conn.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete"))
        await conn.execute(text("DELETE FROM audit_log"))
        if pg:
            await conn.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete"))
        await conn.execute(text("UPDATE org_users SET account_state='active', risk_score=0"))
        await conn.execute(text("UPDATE devices SET blocked=false, login_hold=false") if pg
                           else text("UPDATE devices SET blocked=0, login_hold=0"))
    await engine.dispose()

    if settings.IAM_FAKE_REDIS:
        print("IAM_FAKE_REDIS is on: Redis state lives in the API process; restart it to clear.")
    else:
        import redis.asyncio as aioredis
        r = aioredis.from_url(settings.REDIS_URL)
        n = 0
        for pattern in ("sess:*", "user_sessions:*", "risk:*", "lastlogin:*", "pending_login:*", "pending_approvals",
                        "mfa_challenge:*", "ratelimit:*"):
            async for key in r.scan_iter(match=pattern):
                await r.delete(key)
                n += 1
        await r.aclose()
        print(f"cleared {n} Redis keys")
    print("demo state reset (identities, baselines, devices and SOC operators kept)")


if __name__ == "__main__":
    asyncio.run(main())
