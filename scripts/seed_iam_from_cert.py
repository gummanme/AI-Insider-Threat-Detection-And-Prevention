r"""Seed the IAM identity store from the CERT dataset.

    python scripts/seed_iam_from_cert.py --cert-root D:\datasets\r4.2 [--limit 200] [--reset]

Reads LDAP/*.csv (identities, roles, departments, supervisors, terminations) and logon.csv
(working hours, known PCs). Home offices/IPs are SIMULATED: CERT has no network data.
Run `alembic -c backend/alembic.ini upgrade head` first.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402

from backend.app.config import settings  # noqa: E402
from backend.app.infrastructure.iam.policy_loader import PolicyStore  # noqa: E402
from backend.app.infrastructure.iam.seed import seed_login_history, seed_org, seed_soc_operators  # noqa: E402


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cert-root", default=settings.CERT_DATASET_PATH, help="folder with LDAP/ and logon.csv")
    ap.add_argument("--limit", type=int, default=None, help="seed only the first N users (sorted by id)")
    ap.add_argument("--apply-terminations", action="store_true",
                    help="lock accounts of employees who leave in LDAP (off by default so their history can be replayed)")
    ap.add_argument("--no-history", action="store_true", help="skip loading logon.csv into login_history")
    ap.add_argument("--reload-history", action="store_true", help="replace login_history from logon.csv")
    ap.add_argument("--reset", action="store_true", help="delete existing identities first")
    args = ap.parse_args()

    root = Path(args.cert_root)
    if not (root / "LDAP").is_dir():
        sys.exit(f"{root / 'LDAP'} not found. Pass --cert-root pointing at the CERT release folder (e.g. r4.2).")

    policies = PolicyStore(settings.RESPONSE_POLICY_PATH, settings.AUTHZ_POLICY_PATH)
    engine = create_async_engine(settings.DATABASE_URL)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    result = await seed_org(
        factory, cert_root=root, org_password=settings.ORG_SEED_PASSWORD, secret_key=settings.SECRET_KEY,
        privileged_roles=policies.response.safeguards.two_person.privileged_job_roles,
        limit_users=args.limit, reset=args.reset, apply_terminations=args.apply_terminations, answers_dir=Path(settings.CERT_ANSWERS_PATH) if Path(settings.CERT_ANSWERS_PATH).is_absolute() else Path(__file__).resolve().parent.parent / settings.CERT_ANSWERS_PATH)
    hist = {"events": 0, "skipped": 0, "device_links": 0}
    if not args.no_history and (root / "logon.csv").exists():
        hist = await seed_login_history(factory, logon_csv=root / "logon.csv", replace=args.reload_history)
    ops = await seed_soc_operators(factory, settings.SOC_SEED_PASSWORD)
    print(f"login history: {hist['events']} events loaded, {hist['device_links']} employee-device links"
          + (f" (already loaded: {hist['skipped']} rows kept)" if hist["skipped"] else ""))
    print(f"seeded {result['users']} users ({result['terminated']} terminated in LDAP), "
          f"{result['devices']} devices, {ops} SOC operators")
    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
