"""Fixtures for the IAM tests: SQLite file DB + fakeredis, no Docker needed."""
from __future__ import annotations

import shutil
from datetime import datetime
from pathlib import Path

import fakeredis
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.application.iam.iam_auth import derive_totp_secret, hash_password
from backend.app.config import settings as base_settings
from backend.app.infrastructure.database.connection import Base
from backend.app.infrastructure.iam import db_models  # noqa: F401  (registers tables)
from backend.app.infrastructure.iam.container import IamContainer
from backend.app.infrastructure.iam.db_models import Device, OrgUser, SocOperator, UserBaseline
from backend.app.infrastructure.iam.policy_loader import PolicyStore
from backend.app.infrastructure.iam.runtime import IamRuntime
from backend.app.infrastructure.security.mfa_crypto import generate_key
from backend.app.main import app

POLICY_DIR = Path(__file__).resolve().parents[2] / "app" / "policies"
SERVICE_KEY = "test-service-key"
PASSWORD = "Pass-word-1!"

USERS = [
    # user_id, job_role, functional_unit, department, privileged
    ("ALI0001", "Accountant", "Finance", "Payroll", False),
    ("BOB0002", "SoftwareEngineer", "ResearchAndEngineering", "Engineering", False),
    ("CAR0003", "ITAdmin", "Administration", "Security", True),
    ("DAN0004", "Director", "Administration", "Personnel", True),
    ("EVE0005", "Salesman", "SalesAndMarketing", "Sales", False),
    ("FRA0006", "Salesman", "SalesAndMarketing", "Sales", False),
    ("ANL0001", "ITAdmin", "Administration", "Security", False),   # analyst1's own employee identity
    ("LED0001", "ITAdmin", "Administration", "Security", False),   # lead1's own employee identity
]


def _user(uid, role, unit, dept, priv) -> OrgUser:
    return OrgUser(user_id=uid, name=f"User {uid}", email=f"{uid.lower()}@dtaa.com", job_role=role,
                   functional_unit=unit, department=dept, is_privileged=priv, account_state="active",
                   employment_status="active", password_hash=PW_HASH,
                   totp_secret=derive_totp_secret(base_settings.SECRET_KEY, uid))


PW_HASH = hash_password(PASSWORD, rounds=4)


@pytest_asyncio.fixture
async def rt(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'iam.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()
    for name in ("response_policy.yaml", "authz_policy.yaml"):
        shutil.copy(POLICY_DIR / name, policy_dir / name)
    policies = PolicyStore(str(policy_dir / "response_policy.yaml"), str(policy_dir / "authz_policy.yaml"))

    # D3.3: tests always use a throwaway MFA key, never the real one from .env.
    settings = base_settings.model_copy(update={"SERVICE_API_KEY": SERVICE_KEY, "ENV": "test",
                                                "SOC_MFA_ENCRYPTION_KEY": generate_key("t1"),
                                                "SOC_MFA_PREVIOUS_KEYS": ""})
    redis = fakeredis.FakeAsyncRedis()
    container = IamContainer(session_factory=factory, redis=redis, policies=policies, settings=settings)
    runtime = IamRuntime.build(container)

    async with factory() as s:
        for uid, role, unit, dept, priv in USERS:
            s.add(_user(uid, role, unit, dept, priv))
            s.add(UserBaseline(user_id=uid, work_start_hour=7, work_end_hour=19, workdays=[0, 1, 2, 3, 4],
                               known_devices=[f"PC-{uid}"], home_city="Seattle", home_country="US",
                               home_lat=47.6062, home_lon=-122.3321, known_countries=["US"]))
            s.add(Device(device_id=f"PC-{uid}", owner_user_id=uid, trust="trusted"))
        pw = hash_password(PASSWORD, rounds=4)
        s.add(SocOperator(username="analyst1", password_hash=pw, role="soc_analyst", org_user_id="ANL0001"))
        s.add(SocOperator(username="analyst2", password_hash=pw, role="soc_analyst"))
        s.add(SocOperator(username="lead1", password_hash=pw, role="soc_lead", org_user_id="LED0001"))
        s.add(SocOperator(username="lead2", password_hash=pw, role="soc_lead"))
        s.add(SocOperator(username="admin1", password_hash=pw, role="admin"))
        await s.commit()

    app.state.iam = runtime
    yield runtime
    app.state.iam = None
    await redis.aclose()
    await engine.dispose()


@pytest_asyncio.fixture
async def client(rt):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def soc_token(client: AsyncClient, username: str) -> dict[str, str]:
    r = await client.post("/api/v1/soc/auth/login", json={"username": username, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


SERVICE = {"X-Service-Key": SERVICE_KEY}


def alert_payload(user: str, threat: str = "Bulk file download before resignation", severity: str = "high",
                  risk: float = 75, **extra) -> dict:
    p = {"user": user, "threat_type": threat, "severity": severity, "risk_score": risk,
         "timestamp": datetime.utcnow().isoformat(), "source_ip": "10.1.4.4", "device": f"PC-{user}",
         "location": "Seattle", "indicators": ["test indicator"], "model": "pytest"}
    p.update(extra)
    return p
