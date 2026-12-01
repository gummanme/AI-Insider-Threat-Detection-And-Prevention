"""AlertAdapter mapping, CERT seeding on a tiny synthetic release, event bus, production guards."""
import asyncio
import csv
from collections import Counter
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.config import Settings
from backend.app.infrastructure.database.connection import Base
from backend.app.infrastructure.iam import db_models
from backend.app.infrastructure.iam.alert_adapter import (
    THREAT_AFTER_HOURS, THREAT_BULK, THREAT_PRIV, classify_threat, fusion_to_alert, risk_to_100, severity_for,
)
from backend.app.infrastructure.iam.seed import (
    baseline_from_profile, clean_unit, parse_ldap, seed_org, seed_soc_operators, LogonProfile,
)
from backend.app.infrastructure.redis.stores import EventBus
from backend.tests.iam.conftest import SERVICE


# ------------------------------------------------------------------- adapter
@pytest.mark.parametrize("score,expected", [(0, 0), (0.249, 38.8), (0.25, 40), (0.375, 54.5), (0.4999, 69), (0.5, 70),
                                            (0.6, 85), (0.69, 98.5), (0.9, 100)])
def test_risk_calibration_matches_fusion_bands(score, expected):
    assert risk_to_100(score) == pytest.approx(expected, abs=0.1)


def test_severity_mapping():
    assert severity_for("LOW", 0) == "low" and severity_for("MEDIUM", 2) == "medium"
    assert severity_for("HIGH", 2) == "high" and severity_for("HIGH", 3) == "critical"


def test_threat_classification():
    assert classify_threat({"usb_connect_count": 4, "file_access_count": 30}, {}) == THREAT_BULK
    assert classify_threat({"unique_pcs": 3}, {"gnn": True}) == THREAT_PRIV
    assert classify_threat({"total_events": 10, "after_hours_events": 8}, {}) == THREAT_AFTER_HOURS


def test_fusion_row_becomes_contract_compliant_alert():
    row = {"session_id": "s-1", "user": "AVM0947", "pc": "PC-0285", "if_score_norm": .88, "lstm_score_norm": .29,
           "gnn_score_norm": .89, "cnn_score_norm": .01, "final_risk_score": .6899, "risk_category": "HIGH",
           "if_flag": 1, "lstm_flag": 1, "gnn_flag": 1, "flag_count": 3, "cnn_anomaly_prediction": 0}
    feat = {"file_access_count": 25, "usb_connect_count": 7, "total_events": 46, "psych_openness": 40}
    a = fusion_to_alert(row, feat, [{"feature": "file_access_count", "feature_value": 25, "contribution_direction": "anomalous"}],
                        timestamp="2010-08-03T10:00:00")
    assert a["severity"] == "critical" and a["threat_type"] == THREAT_BULK and a["risk_score"] > 95
    assert a["alert_id"] == "s-1" and a["device"] == "PC-0285"
    assert any("file_access_count" in i for i in a["indicators"])
    assert a["features"]["psych"] == {"openness": 40.0}
    from backend.app.domain.iam.entities import IngestAlert
    IngestAlert.model_validate(a)          # the contract the ingest endpoint enforces


# ---------------------------------------------------------------------- seed
def make_release(root: Path) -> Path:
    ldap = root / "LDAP"
    ldap.mkdir(parents=True)
    head = ["employee_name", "user_id", "email", "role", "business_unit", "functional_unit", "department", "team", "supervisor"]
    jan = [["Ann Lee", "ANN0001", "ann@x.com", "Accountant", "1", "4 - Finance", "2 - Payroll", "1 - Pay", "Bob Boss"],
           ["Bob Boss", "BOB0001", "bob@x.com", "Director", "1", "1 - Adminstration", "1 - Personnel", "", ""],
           ["Cy Quit", "CYQ0001", "cy@x.com", "ITAdmin", "1", "1 - Adminstration", "6 - Security", "", "Bob Boss"]]
    feb = [r for r in jan if r[1] != "CYQ0001"]
    for name, rows in (("2010-01.csv", jan), ("2010-02.csv", feb)):
        with (ldap / name).open("w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(head)
            w.writerows(rows)
    with (root / "logon.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "date", "user", "pc", "activity"])
        for day in range(4, 9):             # Mon-Fri 2010-01-04..08
            for uid, pc in (("ANN0001", "PC-1"), ("BOB0001", "PC-2")):
                w.writerow([f"{{a{day}{uid}}}", f"01/{day:02d}/2010 08:30:00", uid, pc, "Logon"])
                w.writerow([f"{{b{day}{uid}}}", f"01/{day:02d}/2010 17:30:00", uid, pc, "Logoff"])
        for i in range(30):                  # enough samples
            w.writerow([f"{{c{i}}}", "01/04/2010 09:00:00", "ANN0001", "PC-1", "Logon"])
    return root


def test_clean_unit_strips_prefix_and_fixes_typo():
    assert clean_unit("4 - Finance") == "Finance" and clean_unit("1 - Adminstration") == "Administration"


def test_ldap_terminations_detected(tmp_path):
    users, months = parse_ldap(make_release(tmp_path / "r") / "LDAP")
    assert months == ["2010-01", "2010-02"]
    assert users["CYQ0001"].last_month == "2010-01" and users["ANN0001"].last_month == "2010-02"
    assert users["ANN0001"].functional_unit == "Finance" and users["ANN0001"].department == "Payroll"


def test_baseline_from_profile_pads_the_observed_window():
    p = LogonProfile(hours=[8] * 40 + [17] * 40, weekdays={0: 20, 1: 20, 2: 20, 3: 20, 4: 20}, pcs=Counter({"PC-1": 50}))
    b = baseline_from_profile(p)
    assert b["work_start_hour"] == 7 and b["work_end_hour"] == 19 and b["workdays"] == [0, 1, 2, 3, 4]
    assert baseline_from_profile(None)["known_devices"] == []


@pytest.mark.asyncio
async def test_seed_org_builds_identities_baselines_devices(tmp_path):
    root = make_release(tmp_path / "r")
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 's.db'}")
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    res = await seed_org(factory, cert_root=root, org_password="x-Pass-1", secret_key="k",
                         privileged_roles=["Director", "ITAdmin"])
    assert res["users"] == 3 and res["terminated"] == 1 and res["devices"] == 2
    again = await seed_org(factory, cert_root=root, org_password="x-Pass-1", secret_key="k", privileged_roles=[])
    assert again["users"] == 0                                    # idempotent
    async with factory() as s:
        ann = await s.get(db_models.OrgUser, "ANN0001")
        cy = await s.get(db_models.OrgUser, "CYQ0001")
        base = await s.get(db_models.UserBaseline, "ANN0001")
        assert ann.supervisor_id == "BOB0001" and ann.functional_unit == "Finance" and not ann.is_privileged
        assert cy.employment_status == "terminated" and cy.termination_date.month == 2 and cy.is_privileged
        assert cy.account_state == "active"                       # history stays replayable by default
        assert base.known_devices == ["PC-1"] and base.work_start_hour <= 8 and base.work_end_hour >= 18
        assert (await s.get(db_models.Device, "PC-1")).owner_user_id == "ANN0001"
        assert await seed_soc_operators(factory, "pw-12345678") == 4
        assert await seed_soc_operators(factory, "pw-12345678") == 0
        ops = {o.username: o for o in (await s.execute(select(db_models.SocOperator))).scalars()}
        # the only ITAdmin in the fixture has left, so no active employee identity can be linked
        assert ops["lead1"].role == "soc_lead" and ops["lead1"].org_user_id is None
    locked = await seed_org(factory, cert_root=root, org_password="x", secret_key="k", privileged_roles=[], reset=True,
                            apply_terminations=True)
    async with factory() as s:
        assert (await s.get(db_models.OrgUser, "CYQ0001")).account_state == "terminated"
    assert locked["users"] == 3
    await engine.dispose()


# ----------------------------------------------------------------------- bus
@pytest.mark.asyncio
async def test_event_bus_delivers_published_events(rt):
    bus: EventBus = rt.container.bus
    got = []

    async def listen():
        async for ev in bus.subscribe():
            if ev:
                got.append(ev)
                return

    task = asyncio.create_task(listen())
    await asyncio.sleep(0.3)
    await bus.publish("alert.new", {"id": 1})
    await asyncio.wait_for(task, 3)
    assert got == [{"type": "alert.new", "data": {"id": 1}}]


@pytest.mark.asyncio
async def test_ingest_publishes_alert_and_action_events(client, rt):
    from backend.tests.iam.conftest import alert_payload
    seen = []

    async def listen():
        async for ev in rt.container.bus.subscribe():
            if ev:
                seen.append(ev["type"])
            if "action.updated" in seen:
                return

    task = asyncio.create_task(listen())
    await asyncio.sleep(0.3)
    await client.post("/api/v1/soc/ingest/alert", headers=SERVICE, json=alert_payload("BOB0002", "Disabled endpoint agent", "medium", 30))
    await asyncio.wait_for(task, 3)
    assert "alert.new" in seen and "action.updated" in seen


# ------------------------------------------------------------ production guard
def test_production_refuses_demo_secrets():
    # _env_file=None: judge the defaults, not whatever the developer's local .env contains
    base = dict(_env_file=None, ENV="production", SECRET_KEY="a" * 64, DATABASE_URL="postgresql+asyncpg://u:p@db/x",
                DEBUG=False)
    with pytest.raises(ValueError, match="SERVICE_API_KEY"):
        Settings(**base)
    ok = dict(base, SERVICE_API_KEY="s" * 32, SOC_SEED_PASSWORD="n" * 20, ORG_SEED_PASSWORD="m" * 20,
              IAM_DEMO_ENDPOINTS=False)
    with pytest.raises(ValueError, match="SOC_MFA_ENCRYPTION_KEY"):      # D3.3: production needs the MFA key
        Settings(**ok)
    from backend.app.infrastructure.security.mfa_crypto import generate_key
    ok["SOC_MFA_ENCRYPTION_KEY"] = generate_key("k1")
    assert Settings(**ok).ENV == "production"
    with pytest.raises(ValueError, match="DEMO_ENDPOINTS"):
        Settings(**{**ok, "IAM_DEMO_ENDPOINTS": True})


@pytest.mark.asyncio
async def test_operators_created_before_employees_get_linked_later(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'l.db'}")
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    assert await seed_soc_operators(factory, "pw-12345678") == 4        # API start-up: no employees yet
    root = make_release(tmp_path / "r")
    # give the fixture a second, active ITAdmin so there is someone to link
    ldap = root / "LDAP"
    for f in ldap.glob("*.csv"):
        with f.open("a", newline="") as fh:
            csv.writer(fh).writerow(["Dee Admin", "DEE0001", "d@x.com", "ITAdmin", "1", "1 - Adminstration", "6 - Security", "", ""])
    await seed_org(factory, cert_root=root, org_password="x", secret_key="k", privileged_roles=["ITAdmin"])
    assert await seed_soc_operators(factory, "pw-12345678") == 1        # one operator linked to DEE0001
    async with factory() as s:
        ops = {o.username: o.org_user_id for o in (await s.execute(select(db_models.SocOperator))).scalars()}
    assert ops["analyst1"] == "DEE0001"
    await engine.dispose()
