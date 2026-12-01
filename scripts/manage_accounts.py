"""Administer accounts now that self-registration is off (Phase A).

    python scripts/manage_accounts.py [--local] legacy-list
    python scripts/manage_accounts.py [--local] legacy-create EMAIL --role analyst     (password prompted)
    python scripts/manage_accounts.py [--local] legacy-set-role EMAIL --role user|analyst|admin
    python scripts/manage_accounts.py [--local] legacy-deactivate EMAIL
    python scripts/manage_accounts.py [--local] legacy-activate EMAIL
    python scripts/manage_accounts.py [--local] legacy-set-password EMAIL   (password prompted)
    python scripts/manage_accounts.py [--local] soc-set-passwords         (one new password for all SOC operators)
    python scripts/manage_accounts.py [--local] employee-set-passwords    (one new password for all employees)
    python scripts/manage_accounts.py employee-totp-uri USER_ID            (MFA enrolment for an authenticator app)

Passwords are read from the environment variable NEW_PASSWORD if set, otherwise prompted (not echoed); they are
never printed. `--local` runs from the host against the Docker PostgreSQL by replacing the host `postgres` in
DATABASE_URL with `localhost`. "Legacy" accounts are the React app's e-mail sign-in (`users` table).
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import bcrypt  # noqa: E402
from sqlalchemy import select, text  # noqa: E402
from sqlalchemy.ext.asyncio import create_async_engine  # noqa: E402

from backend.app.config import settings  # noqa: E402

ROLES = ("user", "analyst", "admin")


def _password(confirm: bool = True) -> str:
    pw = os.environ.get("NEW_PASSWORD")
    if not pw:
        pw = getpass.getpass("New password: ")
        if confirm and pw != getpass.getpass("Repeat: "):
            sys.exit("Passwords do not match.")
    if len(pw) < 12:
        sys.exit("Use at least 12 characters.")
    return pw


def _hash(pw: str, rounds: int = 12) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=rounds)).decode()


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--local", action="store_true", help="connect to localhost instead of the 'postgres' service")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("legacy-list")
    for name in ("legacy-create", "legacy-set-role"):
        p = sub.add_parser(name)
        p.add_argument("email")
        p.add_argument("--role", choices=ROLES, required=True)
    for name in ("legacy-deactivate", "legacy-activate", "legacy-set-password"):
        sub.add_parser(name).add_argument("email")
    sub.add_parser("soc-set-passwords")
    sub.add_parser("employee-set-passwords")
    sub.add_parser("employee-totp-uri", help="print an otpauth:// URI to enrol one employee in an authenticator app"
                   ).add_argument("user_id")
    a = ap.parse_args()

    url = settings.DATABASE_URL.replace("@postgres:", "@localhost:") if a.local else settings.DATABASE_URL

    if a.cmd == "employee-totp-uri":
        # With IAM_DEMO_ENDPOINTS off, MFA challenges are answered from a real authenticator app.
        # Use the secret the server actually checks (org_users.totp_secret). Re-deriving it from SECRET_KEY is wrong
        # once SECRET_KEY has been rotated, because the stored secrets were derived from the key in use at seeding.
        import pyotp
        engine = create_async_engine(url)
        async with engine.connect() as conn:
            secret = (await conn.execute(text("SELECT totp_secret FROM org_users WHERE user_id = :u"),
                                         {"u": a.user_id.upper()})).scalar()
        await engine.dispose()
        if not secret:
            sys.exit(f"No employee {a.user_id.upper()} (or no MFA secret stored).")
        print(pyotp.TOTP(secret).provisioning_uri(name=a.user_id.upper(), issuer_name="AI-ITDPS demo"))
        print("Open this URI as a QR code (or paste the secret) in an authenticator app. Treat it like a password.")
        return

    engine = create_async_engine(url)
    async with engine.begin() as conn:
        if a.cmd == "legacy-list":
            rows = (await conn.execute(text(
                "SELECT u.email, r.name, u.is_active FROM users u LEFT JOIN roles r ON r.id = u.role_id "
                "ORDER BY u.email"))).all()
            for email, role, active in rows:
                print(f"{email:45s} {role or '-':8s} {'active' if active else 'inactive'}")
            print(f"{len(rows)} account(s)")
        elif a.cmd in ("legacy-create", "legacy-set-role"):
            role_id = (await conn.execute(text("SELECT id FROM roles WHERE name = :n"), {"n": a.role})).scalar()
            if role_id is None:
                role_id = uuid.uuid4()
                await conn.execute(text("INSERT INTO roles (id, name, description) VALUES (:i, :n, :d)"),
                                   {"i": role_id, "n": a.role, "d": f"Standard {a.role} role"})
            exists = (await conn.execute(text("SELECT 1 FROM users WHERE email = :e"), {"e": a.email})).scalar()
            if a.cmd == "legacy-create":
                if exists:
                    sys.exit(f"{a.email} already exists; use legacy-set-role.")
                await conn.execute(text(
                    "INSERT INTO users (id, email, hashed_password, is_active, role_id) VALUES (:i, :e, :h, true, :r)"),
                    {"i": uuid.uuid4(), "e": a.email, "h": _hash(_password()), "r": role_id})
                print(f"created {a.email} ({a.role})")
            else:
                if not exists:
                    sys.exit(f"No account {a.email}.")
                await conn.execute(text("UPDATE users SET role_id = :r WHERE email = :e"), {"r": role_id, "e": a.email})
                print(f"{a.email} is now {a.role}")
        elif a.cmd == "legacy-set-password":
            n = (await conn.execute(text("UPDATE users SET hashed_password = :h WHERE email = :e"),
                                    {"h": _hash(_password()), "e": a.email})).rowcount
            print(f"{a.email}: {'password changed' if n else 'not found'}")
        elif a.cmd in ("legacy-deactivate", "legacy-activate"):
            n = (await conn.execute(text("UPDATE users SET is_active = :v WHERE email = :e"),
                                    {"v": a.cmd == "legacy-activate", "e": a.email})).rowcount
            print(f"{a.email}: {'updated' if n else 'not found'}")
        elif a.cmd == "soc-set-passwords":
            n = (await conn.execute(text("UPDATE soc_operators SET password_hash = :h"),
                                    {"h": _hash(_password())})).rowcount
            print(f"{n} SOC operator password(s) changed. Set SOC_SEED_PASSWORD in .env to the same value.")
        elif a.cmd == "employee-set-passwords":
            n = (await conn.execute(text("UPDATE org_users SET password_hash = :h"),
                                    {"h": _hash(_password(), rounds=8)})).rowcount
            print(f"{n} employee password(s) changed. Set ORG_SEED_PASSWORD in .env (and PORTAL_DEMO_PASSWORD in "
                  "the portal's .env, if its demo mode is used) to the same value.")
    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
