"""D3.0 baseline: authentication and authorisation behaviour BEFORE the D3 migration.

Purpose: every later D3 step must keep these tests green (or change them deliberately, in the same commit, with the
reason). Three parts:
  1. Route inventory: every SOC / IAM / detection / compat route and the role its dependencies require, frozen.
  2. Current behaviour that must be preserved: role matrix, token separation, SOC login and throttling, refresh,
     inactive operators, self-action rule, approvals, WebSocket rejection, audit.
  3. D3 targets as strict expected failures (xfail strict=True): they fail today; when a D3 step implements one,
     pytest reports XPASS -> failure, and the marker must be removed in that step.
"""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from backend.app.infrastructure.iam.db_models import AuditLogEntry, SocOperator
from backend.app.main import app
from backend.tests.iam.conftest import PASSWORD, SERVICE, alert_payload, soc_token

# ------------------------------------------------------------------------------------------- 1. route inventory
EXPECTED_ROUTE_ROLES = {
    ("GET", "/api/activity"): "analyst", ("POST", "/api/activity/{event_id}/decision"): "analyst",
    ("GET", "/api/alerts"): "analyst", ("POST", "/api/alerts/{alert_id}/action"): "analyst",
    ("POST", "/api/v1/detection/events"): "service_or_lead", ("GET", "/api/v1/detection/model"): "analyst",
    ("POST", "/api/v1/detection/sessions/flush"): "service_or_lead", ("GET", "/api/v1/detection/sessions/open"): "analyst",
    ("POST", "/api/v1/detection/shadow/score"): "service_or_lead", ("GET", "/api/v1/detection/shadow/scores"): "analyst",
    ("GET", "/api/v1/detection/shadow/summary"): "analyst",
    ("POST", "/api/v1/iam/auth/login"): "public", ("POST", "/api/v1/iam/auth/login/claim"): "public",
    ("GET", "/api/v1/iam/auth/login/{login_id}/status"): "public", ("POST", "/api/v1/iam/auth/logout"): "public",
    ("GET", "/api/v1/iam/auth/me"): "public", ("POST", "/api/v1/iam/auth/mfa/step-up"): "public",
    ("POST", "/api/v1/iam/auth/mfa/verify"): "public", ("POST", "/api/v1/iam/auth/refresh"): "public",
    ("POST", "/api/v1/iam/authz/check"): "service", ("POST", "/api/v1/iam/authz/elevate"): "lead",
    ("GET", "/api/v1/iam/dev/totp/{user_id}"): "service", ("GET", "/api/v1/iam/users"): "analyst",
    ("GET", "/api/v1/iam/users/{user_id}"): "analyst",
    ("POST", "/api/v1/soc/actions/block-device"): "analyst", ("POST", "/api/v1/soc/actions/force-mfa"): "analyst",
    ("GET", "/api/v1/soc/actions/log"): "analyst", ("POST", "/api/v1/soc/actions/mark-false-positive"): "analyst",
    ("GET", "/api/v1/soc/actions/pending"): "analyst", ("POST", "/api/v1/soc/actions/suspend-account"): "analyst",
    ("POST", "/api/v1/soc/actions/terminate-session"): "analyst", ("POST", "/api/v1/soc/actions/{action_id}/approve"): "analyst",
    ("POST", "/api/v1/soc/actions/{action_id}/reject"): "analyst", ("POST", "/api/v1/soc/actions/{action_id}/undo"): "analyst",
    ("GET", "/api/v1/soc/activity"): "analyst", ("GET", "/api/v1/soc/alerts"): "analyst",
    ("GET", "/api/v1/soc/alerts/{alert_id}"): "analyst", ("GET", "/api/v1/soc/audit"): "lead",
    ("GET", "/api/v1/soc/audit/verify"): "lead", ("GET", "/api/v1/soc/auth/config"): "public",
    ("POST", "/api/v1/soc/auth/demo-login"): "public", ("POST", "/api/v1/soc/auth/login"): "public",
    ("POST", "/api/v1/soc/auth/logout"): "public",          # D3.1: validates its own bearer token
    ("GET", "/api/v1/soc/auth/me"): "analyst", ("POST", "/api/v1/soc/auth/refresh"): "public",
    ("GET", "/api/v1/soc/feedback"): "lead", ("GET", "/api/v1/soc/iam/devices/{device_id}"): "analyst",
    ("GET", "/api/v1/soc/iam/employees"): "analyst", ("GET", "/api/v1/soc/iam/employees/{user_id}"): "analyst",
    ("GET", "/api/v1/soc/iam/employees/{user_id}/logins"): "analyst", ("GET", "/api/v1/soc/iam/summary"): "analyst",
    ("GET", "/api/v1/soc/incidents"): "analyst", ("GET", "/api/v1/soc/incidents/counts"): "analyst",
    ("GET", "/api/v1/soc/incidents/{incident_id}"): "analyst",
    ("POST", "/api/v1/soc/incidents/{incident_id}/acknowledge"): "analyst",
    ("POST", "/api/v1/soc/incidents/{incident_id}/assign"): "analyst",
    ("POST", "/api/v1/soc/incidents/{incident_id}/close"): "analyst",      # lead enforced inside the service
    ("POST", "/api/v1/soc/incidents/{incident_id}/investigate"): "analyst",
    ("POST", "/api/v1/soc/incidents/{incident_id}/notes"): "analyst",
    ("POST", "/api/v1/soc/incidents/{incident_id}/reopen"): "analyst",
    ("POST", "/api/v1/soc/incidents/{incident_id}/resolve"): "analyst",
    ("POST", "/api/v1/soc/ingest/alert"): "service_or_lead", ("GET", "/api/v1/soc/logins/pending"): "analyst",
    ("POST", "/api/v1/soc/logins/{event_id}/approve"): "analyst", ("POST", "/api/v1/soc/logins/{event_id}/deny"): "analyst",
    ("GET", "/api/v1/soc/overview"): "analyst", ("GET", "/api/v1/soc/policy"): "analyst",
    ("PUT", "/api/v1/soc/policy"): "admin", ("GET", "/api/v1/soc/risk/{user_id}/history"): "analyst",
    ("GET", "/api/v1/soc/stats"): "analyst", ("WS", "/api/v1/soc/ws"): "ws-ticket",
    ("POST", "/api/v1/soc/ws-ticket"): "analyst",                       # D3.2
    ("GET", "/api/v1/soc/alerts/{alert_id}/explanation"): "analyst",    # alert explainability in the console
}


def current_route_roles() -> dict[tuple[str, str], str]:
    from backend.app.presentation.api.v1 import detection
    from backend.app.presentation.api.v1.iam import compat, deps, employee, identity, incidents, risk, soc
    names = {deps.analyst: "analyst", deps.lead: "lead", deps.admin: "admin",
             deps.service_or_operator: "service_or_lead", deps.require_service: "service"}

    def walk(dep, acc):
        for d in dep.dependencies:
            if d.call in names:
                acc.add(names[d.call])
            walk(d, acc)
    out = {}
    for mod, prefix in ((soc, "/api/v1"), (incidents, "/api/v1"), (risk, "/api/v1"), (employee, "/api/v1"),
                        (identity, "/api/v1"), (detection, "/api/v1"), (compat, "")):
        for r in mod.router.routes:
            if getattr(r, "methods", None):
                acc: set[str] = set()
                walk(r.dependant, acc)
                for m in r.methods:
                    out[(m, prefix + r.path)] = ",".join(sorted(acc)) or "public"
            else:
                out[("WS", prefix + r.path)] = "ws-ticket"
    return out


def test_route_inventory_and_required_roles_are_unchanged():
    current = current_route_roles()
    assert len(EXPECTED_ROUTE_ROLES) == 73          # 70 at D3.0 + logout (D3.1) + ws-ticket (D3.2) + alert explanation
    added = sorted(set(current) - set(EXPECTED_ROUTE_ROLES))
    removed = sorted(set(EXPECTED_ROUTE_ROLES) - set(current))
    changed = sorted(k for k in set(current) & set(EXPECTED_ROUTE_ROLES) if current[k] != EXPECTED_ROUTE_ROLES[k])
    assert not added and not removed and not changed, {"added": added, "removed": removed, "changed": changed}


# ------------------------------------------------------------------------------------------- 2. preserved behaviour
ANALYST_GETS = ["/api/v1/soc/alerts", "/api/v1/soc/stats", "/api/v1/soc/overview", "/api/v1/soc/incidents",
                "/api/v1/soc/actions/log", "/api/v1/soc/actions/pending", "/api/v1/soc/activity",
                "/api/v1/soc/logins/pending", "/api/v1/soc/policy", "/api/v1/soc/iam/summary",
                "/api/v1/soc/iam/employees", "/api/v1/iam/users", "/api/v1/soc/auth/me", "/api/alerts", "/api/activity",
                "/api/v1/detection/model"]
LEAD_GETS = ["/api/v1/soc/audit", "/api/v1/soc/audit/verify", "/api/v1/soc/feedback"]


@pytest.mark.asyncio
async def test_role_matrix_for_read_routes(client):
    tokens = {u: await soc_token(client, u) for u in ("analyst2", "lead2", "admin1")}
    for path in ANALYST_GETS:
        assert (await client.get(path)).status_code == 401, path
        for u in tokens:
            assert (await client.get(path, headers=tokens[u])).status_code == 200, (path, u)
    for path in LEAD_GETS:
        assert (await client.get(path)).status_code == 401, path
        assert (await client.get(path, headers=tokens["analyst2"])).status_code == 403, path
        assert (await client.get(path, headers=tokens["lead2"])).status_code == 200, path
        assert (await client.get(path, headers=tokens["admin1"])).status_code == 200, path


@pytest.mark.asyncio
async def test_role_matrix_for_privileged_writes(client):
    an, lead = await soc_token(client, "analyst2"), await soc_token(client, "lead2")
    assert (await client.put("/api/v1/soc/policy", headers=lead, json={"yaml": "version: 1 # x"})).status_code == 403
    assert (await client.put("/api/v1/soc/policy", headers=an, json={"yaml": "version: 1 # x"})).status_code == 403
    body = alert_payload("BOB0002")
    assert (await client.post("/api/v1/soc/ingest/alert", json=body)).status_code == 401
    assert (await client.post("/api/v1/soc/ingest/alert", headers=an, json=body)).status_code == 403
    assert (await client.post("/api/v1/iam/authz/elevate", headers=an,
                              json={"user": "BOB0002", "role": "db_admin"})).status_code == 403
    assert (await client.post("/api/v1/iam/authz/check",
                              json={"user": "BOB0002", "action": "file.read", "resource": "x"})).status_code == 401


@pytest.fixture
def real_legacy_auth():
    """Older legacy-API test modules install a global mock for get_current_active_user at import time and never
    remove it; remove it for this test so the real legacy authentication is exercised, then restore it."""
    from backend.app.presentation.api.dependencies import get_current_active_user
    saved = app.dependency_overrides.pop(get_current_active_user, None)
    yield
    if saved is not None:
        app.dependency_overrides[get_current_active_user] = saved


@pytest.mark.asyncio
async def test_tokens_of_one_system_are_refused_by_the_others(client, real_legacy_auth):
    from backend.app.infrastructure.security.jwt_handler import SecurityService
    soc = await soc_token(client, "analyst2")
    legacy = {"Authorization": "Bearer " + SecurityService().create_access_token(subject="u1", role="admin")}
    emp_login = await client.post("/api/v1/iam/auth/login", json={"user_id": "BOB0002", "password": PASSWORD,
                                                                   "device_id": "PC-BOB0002", "ip": ""})
    emp = {"Authorization": "Bearer " + emp_login.json()["access_token"]}
    soc_refresh = (await client.post("/api/v1/soc/auth/login", json={"username": "lead2", "password": PASSWORD})
                   ).json()["refresh_token"]
    assert (await client.get("/api/v1/soc/alerts", headers=legacy)).status_code == 401
    assert (await client.get("/api/v1/soc/alerts", headers=emp)).status_code == 401
    assert (await client.get("/api/v1/soc/alerts", headers={"Authorization": "Bearer " + soc_refresh})).status_code == 401
    assert (await client.get("/api/v1/iam/auth/me", headers=soc)).status_code == 401
    assert (await client.get("/api/v1/alerts", headers=soc)).status_code == 401
    assert (await client.get("/api/v1/alerts", headers=emp)).status_code == 401


@pytest.mark.asyncio
async def test_soc_login_failure_is_audited_and_throttled(client, rt):
    for i in range(5):
        assert (await client.post("/api/v1/soc/auth/login", json={"username": "analyst2", "password": f"x{i}"})).status_code == 401
    assert (await client.post("/api/v1/soc/auth/login", json={"username": "analyst2", "password": PASSWORD})).status_code == 429
    async with rt.container.read() as s:
        ev = (await s.execute(select(AuditLogEntry.event_type).where(AuditLogEntry.subject == "analyst2"))).scalars().all()
    assert ev.count("soc.login_failed") == 5 and "auth.throttled" in ev


@pytest.mark.asyncio
async def test_successful_soc_login_returns_operator_and_is_audited(client, rt):
    r = await client.post("/api/v1/soc/auth/login", json={"username": "lead2", "password": PASSWORD})
    body = r.json()
    assert r.status_code == 200 and body["operator"]["role"] == "soc_lead" and body["token_type"] == "bearer"
    me = (await client.get("/api/v1/soc/auth/me", headers={"Authorization": "Bearer " + body["access_token"]})).json()
    assert me["username"] == "lead2" and me["role"] == "soc_lead"
    async with rt.container.read() as s:
        assert "soc.login" in (await s.execute(select(AuditLogEntry.event_type).where(
            AuditLogEntry.subject == "lead2"))).scalars().all()


@pytest.mark.asyncio
async def test_refresh_works_and_inactive_operator_cannot_sign_in_or_refresh(client, rt):
    tok = (await client.post("/api/v1/soc/auth/login", json={"username": "analyst2", "password": PASSWORD})).json()
    r = await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": tok["refresh_token"]})
    assert r.status_code == 200 and r.json()["access_token"]
    async with rt.container.write() as s:
        (await s.get(SocOperator, "analyst2")).is_active = False
    assert (await client.post("/api/v1/soc/auth/login", json={"username": "analyst2", "password": PASSWORD})).status_code == 401
    assert (await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": tok["refresh_token"]})).status_code == 401


@pytest.mark.asyncio
async def test_demo_login_is_refused_when_disabled(client, rt):
    rt.container.settings = rt.container.settings.model_copy(update={"SOC_DEMO_AUTOLOGIN": False})
    assert (await client.post("/api/v1/soc/auth/demo-login", json={"role": "admin"})).status_code == 404
    assert (await client.get("/api/v1/soc/auth/config")).json()["demo_login"] is False


@pytest.mark.asyncio
async def test_self_action_rule_and_suspension_needs_a_lead(client):
    a1 = await soc_token(client, "analyst1")                    # analyst1's own employee identity is ANL0001
    r = await client.post("/api/v1/soc/actions/force-mfa", headers=a1, json={"user_id": "ANL0001"})
    assert r.status_code == 403
    an = await soc_token(client, "analyst2")
    staged = (await client.post("/api/v1/soc/actions/suspend-account", headers=an, json={"user_id": "BOB0002"})).json()
    assert staged["staged"] is True
    assert (await client.post(f"/api/v1/soc/actions/{staged['action']['id']}/approve", headers=an)).status_code == 403


def ws_outcome(url: str):
    """('accepted', first message) or ('closed', close code). TestClient is used WITHOUT its lifespan, so the IAM
    runtime installed by the `rt` fixture stays in place (running the lifespan would try the Docker database)."""
    c = TestClient(app)
    try:
        with c.websocket_connect(url) as ws:
            return "accepted", ws.receive_json()
    except WebSocketDisconnect as exc:
        return "closed", exc.code


def test_websocket_refuses_missing_or_invalid_tokens(rt):
    assert ws_outcome("/api/v1/soc/ws?token=not-a-jwt") == ("closed", 4401)
    assert ws_outcome("/api/v1/soc/ws?token=") == ("closed", 4401)


@pytest.mark.asyncio
async def test_websocket_no_longer_accepts_a_valid_access_token_in_the_url(client):
    """D3.2 changed this baseline: until D3.1 a SOC access token in the URL opened the feed. It is now refused (4401);
    the feed opens only with a single-use ticket sent in the first message (test_d3_2_ws_tickets.py)."""
    h = await soc_token(client, "lead2")
    assert ws_outcome("/api/v1/soc/ws?token=" + h["Authorization"][7:]) == ("closed", 4401)


@pytest.mark.asyncio
async def test_audit_chain_verifies_after_auth_activity(client, rt):
    for u in ("analyst2", "lead2"):
        await soc_token(client, u)
    await client.post("/api/v1/soc/auth/login", json={"username": "lead2", "password": "wrong"})
    async with rt.container.read() as s:
        assert (await rt.container.audit.verify_chain(s)).ok


# ------------------------------------------------------------------------------------------- 3. D3 targets
D31 = "D3.1 server-side SOC sessions"


@pytest.mark.asyncio
async def test_target_deactivated_operator_access_token_is_rejected(client, rt):
    h = await soc_token(client, "analyst2")
    async with rt.container.write() as s:
        (await s.get(SocOperator, "analyst2")).is_active = False
    assert (await client.get("/api/v1/soc/alerts", headers=h)).status_code == 401


@pytest.mark.asyncio
async def test_target_role_downgrade_applies_immediately(client, rt):
    # D3.1 decision (owner): any role change INVALIDATES the session (401), it is not silently re-scoped (403).
    h = await soc_token(client, "lead2")
    async with rt.container.write() as s:
        (await s.get(SocOperator, "lead2")).role = "soc_analyst"
    assert (await client.get("/api/v1/soc/audit", headers=h)).status_code == 401
    assert (await client.get("/api/v1/soc/alerts", headers=h)).status_code == 401      # the session is gone


@pytest.mark.asyncio
async def test_target_logout_revokes_access_and_refresh(client):
    tok = (await client.post("/api/v1/soc/auth/login", json={"username": "lead2", "password": PASSWORD})).json()
    h = {"Authorization": "Bearer " + tok["access_token"]}
    assert (await client.post("/api/v1/soc/auth/logout", headers=h)).status_code == 200
    assert (await client.get("/api/v1/soc/alerts", headers=h)).status_code == 401
    assert (await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": tok["refresh_token"]})).status_code == 401


@pytest.mark.asyncio
async def test_target_refresh_token_is_single_use(client):
    tok = (await client.post("/api/v1/soc/auth/login", json={"username": "lead2", "password": PASSWORD})).json()
    assert (await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": tok["refresh_token"]})).status_code == 200
    assert (await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": tok["refresh_token"]})).status_code == 401


@pytest.mark.asyncio
async def test_target_websocket_refuses_access_token_in_url(client):
    h = await soc_token(client, "lead2")
    assert ws_outcome("/api/v1/soc/ws?token=" + h["Authorization"][7:])[0] == "closed"


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="D3.3 operator MFA: a password alone must not issue SOC tokens")
@pytest.mark.asyncio
async def test_target_soc_login_requires_mfa(client):
    r = await client.post("/api/v1/soc/auth/login", json={"username": "lead2", "password": PASSWORD})
    assert "access_token" not in r.json()
