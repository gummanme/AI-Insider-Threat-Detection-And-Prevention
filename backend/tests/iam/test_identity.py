"""Identity directory: login dataset, devices, connections, and the SOC API that serves them."""
import os
import sqlite3
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.infrastructure.database.connection import Base
from backend.app.infrastructure.iam.db_models import LoginHistory, OrgUser, UserDevice
from backend.app.infrastructure.iam.seed import seed_login_history, seed_org
from backend.tests.iam.conftest import PASSWORD, SERVICE, soc_token
from backend.tests.iam.test_adapter_seed_bus import make_release

ROOT = Path(__file__).resolve().parents[3]


# ------------------------------------------------------------------------ dataset seeding
@pytest.mark.asyncio
async def test_login_history_loaded_with_devices_and_summary(tmp_path):
    root = make_release(tmp_path / "r")
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'h.db'}")
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    await seed_org(factory, cert_root=root, org_password="x", secret_key="k", privileged_roles=[])
    res = await seed_login_history(factory, logon_csv=root / "logon.csv")
    assert res["events"] == 5 * 2 * 2 + 30 and res["device_links"] == 2
    async with factory() as s:
        ann = await s.get(OrgUser, "ANN0001")
        assert ann.login_count == 5 + 30 and ann.first_login_at == datetime(2010, 1, 4, 8, 30)
        assert ann.last_login_at == datetime(2010, 1, 8, 8, 30)
        link = await s.get(UserDevice, ("ANN0001", "PC-1"))
        assert link.logon_count == 35 and link.is_primary
        rows = (await s.execute(select(LoginHistory).where(LoginHistory.user_id == "BOB0001")
                                .order_by(LoginHistory.ts))).scalars().all()
        assert [r.activity for r in rows[:2]] == ["Logon", "Logoff"]
        assert rows[0].device_id == "PC-2" and rows[0].source == "cert"
    again = await seed_login_history(factory, logon_csv=root / "logon.csv")       # idempotent
    assert again["events"] == 0 and again["skipped"] > 0
    async with factory() as s:
        assert (await s.execute(select(func.count()).select_from(LoginHistory))).scalar_one() == res["events"]
    reload = await seed_login_history(factory, logon_csv=root / "logon.csv", replace=True)
    assert reload["events"] == res["events"]
    await engine.dispose()


# -------------------------------------------------------------------- live logins feed the dataset
def workday_morning() -> str:
    """Most recent weekday 10:00 UTC, so results never depend on when the suite runs."""
    from datetime import timedelta
    d = datetime.utcnow().replace(hour=10, minute=0, second=0, microsecond=0)
    while d > datetime.utcnow() or d.weekday() > 4:
        d -= timedelta(days=1)
    return d.isoformat()


async def login(client, uid, device, **kw):
    r = await client.post("/api/v1/iam/auth/login", headers=SERVICE, json={
        "user_id": uid, "password": PASSWORD, "device_id": device, "ip": "10.1.5.5", "timestamp": workday_morning(), **kw})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "authenticated", r.json()
    return r.json()


@pytest.mark.asyncio
async def test_live_login_logoff_are_recorded_and_devices_link_employees(client, rt):
    a = await login(client, "BOB0002", "PC-BOB0002")
    await login(client, "BOB0002", "PC-BOB0002")
    await login(client, "EVE0005", "PC-BOB0002")                # a second employee on Bob's PC
    await client.post("/api/v1/iam/auth/logout", headers={"Authorization": f"Bearer {a['access_token']}"})
    h = await soc_token(client, "analyst1")

    prof = (await client.get("/api/v1/soc/iam/employees/BOB0002", headers=h)).json()
    assert prof["authentication"]["logins"] == 2 and prof["authentication"]["last_login"]
    dev = prof["devices"][0]
    assert dev["id"] == "PC-BOB0002" and dev["logons"] == 2 and dev["primary"]
    assert dev["also_used_by"][0]["id"] == "EVE0005"
    assert prof["connections"]["shared_device_colleagues"][0]["id"] == "EVE0005"
    acts = [x["activity"] for x in prof["logins"]["items"]]
    assert acts.count("Logon") == 2 and acts.count("Logoff") == 1 and prof["logins"]["items"][0]["source"] == "iam"

    eve = (await client.get("/api/v1/soc/iam/employees/EVE0005", headers=h)).json()
    assert eve["connections"]["shared_device_colleagues"][0]["id"] == "BOB0002"


# ------------------------------------------------------------------------------------ API
@pytest.mark.asyncio
async def test_directory_filters_sorting_and_paging(client):
    await login(client, "ALI0001", "PC-ALI0001")
    await login(client, "BOB0002", "PC-BOB0002")
    h = await soc_token(client, "analyst1")
    d = (await client.get("/api/v1/soc/iam/employees?limit=3", headers=h)).json()
    assert d["total"] == 8 and len(d["items"]) == 3
    assert {"id", "name", "role", "state", "first_login", "last_login", "logins", "devices", "risk"} <= set(d["items"][0])
    assert [e["id"] for e in (await client.get("/api/v1/soc/iam/employees?q=ali", headers=h)).json()["items"]] == ["ALI0001"]
    assert (await client.get("/api/v1/soc/iam/employees?unit=Finance", headers=h)).json()["total"] == 1
    by_login = (await client.get("/api/v1/soc/iam/employees?sort=last_login&limit=2", headers=h)).json()["items"]
    assert {e["id"] for e in by_login} == {"ALI0001", "BOB0002"}
    page2 = (await client.get("/api/v1/soc/iam/employees?limit=3&offset=3", headers=h)).json()["items"]
    assert len(page2) == 3 and not {e["id"] for e in page2} & {e["id"] for e in d["items"]}
    assert (await client.get("/api/v1/soc/iam/employees?sort=bogus", headers=h)).status_code == 422


@pytest.mark.asyncio
async def test_profile_covers_authn_authz_and_connections(client):
    h = await soc_token(client, "analyst1")
    t = await login(client, "ALI0001", "PC-ALI0001")
    await client.post("/api/v1/soc/ingest/alert", headers=SERVICE, json={
        "user": "ALI0001", "threat_type": "Bulk file download before resignation", "severity": "high",
        "risk_score": 50, "device": "PC-ALI0001"})
    p = (await client.get("/api/v1/soc/iam/employees/ALI0001", headers=h)).json()
    assert p["identity"]["role"] == "Accountant" and p["identity"]["unit"] == "Finance"
    assert p["authentication"]["mfa_method"] == "TOTP" and p["authentication"]["sessions"][0]["device"] == "PC-ALI0001"
    assert p["authentication"]["baseline"]["home"].startswith("Seattle")
    assert p["authentication"]["recent_attempts"][0]["outcome"] in ("allow", "step_up")
    actions = {g["action"] for g in p["authorisation"]["permissions"]}
    assert "payroll.export" in actions and "db.query" not in actions
    assert "finance_analyst" in p["authorisation"]["roles"]
    assert "blocked_category" in {r["kind"] for r in p["authorisation"]["restrictions"]}   # bulk-download playbook
    assert p["alerts"][0]["threat"].startswith("Bulk") and p["actions"]
    assert t["session_id"][:8] == p["authentication"]["sessions"][0]["id"]
    assert (await client.get("/api/v1/soc/iam/employees/NOBODY", headers=h)).status_code == 404


@pytest.mark.asyncio
async def test_login_history_paging_and_device_detail(client, rt):
    for _ in range(4):
        await login(client, "BOB0002", "PC-BOB0002")
    await login(client, "FRA0006", "PC-BOB0002")
    h = await soc_token(client, "analyst1")
    p1 = (await client.get("/api/v1/soc/iam/employees/BOB0002/logins?limit=3", headers=h)).json()
    assert p1["total"] == 4 and len(p1["items"]) == 3
    last = p1["items"][-1]["id"]
    p2 = (await client.get(f"/api/v1/soc/iam/employees/BOB0002/logins?limit=3&before_id={last}", headers=h)).json()
    assert len(p2["items"]) == 1
    d = (await client.get("/api/v1/soc/iam/devices/PC-BOB0002", headers=h)).json()
    assert d["owner"] == "BOB0002" and {u["id"] for u in d["users"]} == {"BOB0002", "FRA0006"}
    assert d["users"][0]["id"] == "BOB0002" and d["recent"][0]["user"] == "FRA0006"
    assert (await client.get("/api/v1/soc/iam/devices/PC-NOPE", headers=h)).status_code == 404
    s = (await client.get("/api/v1/soc/iam/summary", headers=h)).json()
    assert s["login_events"] == 5 and s["shared_devices"] == 1 and "Finance" in s["units"] and s["employees"] == 8


@pytest.mark.asyncio
async def test_identity_endpoints_need_a_soc_login(client):
    for path in ("/summary", "/employees", "/employees/BOB0002", "/employees/BOB0002/logins", "/devices/PC-1"):
        assert (await client.get("/api/v1/soc/iam" + path)).status_code == 401


# ------------------------------------------------------------------------ migration + view
def test_migration_creates_tables_and_connections_view(tmp_path):
    db = tmp_path / "m.db"
    env = {**os.environ, "DATABASE_URL": f"sqlite+aiosqlite:///{db}"}
    code = ("from alembic.config import Config; from alembic import command; "
            "c=Config('backend/alembic.ini'); c.set_main_option('script_location','backend/alembic'); "
            "command.upgrade(c,'head')")
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-800:]
    con = sqlite3.connect(db)
    names = {x[0] for x in con.execute("select name from sqlite_master")}
    assert {"login_history", "user_devices", "employee_connections"} <= names
    cols = {x[1] for x in con.execute("pragma table_info(org_users)")}
    assert {"first_login_at", "last_login_at", "login_count"} <= cols
    now = "2010-01-01 00:00:00"
    for uid, sup in (("A1", None), ("B2", "A1"), ("C3", "A1")):
        con.execute(
            "insert into org_users (user_id,name,email,job_role,business_unit,functional_unit,department,team,supervisor,"
            "supervisor_id,employment_status,account_state,is_privileged,password_hash,totp_secret,risk_score,login_count)"
            " values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, uid, "", "", "", "", "", "", "", sup, "active", "active", 0, "", "", 0, 0))
    for uid, dev, n in (("B2", "PC-9", 3), ("C3", "PC-9", 1)):
        con.execute("insert into user_devices values (?,?,?,?,?,?)", (uid, dev, now, now, n, 1))
    con.commit()
    rows = set(con.execute("select user_id, other_user_id, kind from employee_connections"))
    assert ("B2", "C3", "shared_device") in rows and ("C3", "B2", "shared_device") in rows
    assert ("B2", "A1", "supervisor") in rows and ("A1", "B2", "direct_report") in rows
    con.close()
