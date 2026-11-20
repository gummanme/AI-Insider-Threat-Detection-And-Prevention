"""D3.1: server-side SOC sessions, invalidation on deactivation / role change, logout, refresh rotation and reuse."""
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from sqlalchemy import select

from backend.app.infrastructure.iam.db_models import AuditLogEntry, SocOperator
from backend.tests.iam.conftest import PASSWORD, SERVICE, alert_payload


async def login(client, user="lead2"):
    r = await client.post("/api/v1/soc/auth/login", json={"username": user, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()


def bearer(tok):
    return {"Authorization": "Bearer " + tok["access_token"]}


async def events(rt, subject):
    async with rt.container.read() as s:
        return (await s.execute(select(AuditLogEntry.event_type).where(AuditLogEntry.subject == subject)
                                .order_by(AuditLogEntry.seq))).scalars().all()


async def chain_ok(rt):
    async with rt.container.read() as s:
        return (await rt.container.audit.verify_chain(s)).ok


@pytest.mark.asyncio
async def test_login_creates_a_server_side_session_bound_to_both_tokens(client, rt):
    tok = await login(client)
    key = rt.container.settings.SECRET_KEY
    a = jwt.decode(tok["access_token"], key, algorithms=["HS256"])
    r = jwt.decode(tok["refresh_token"], key, algorithms=["HS256"])
    assert a["sid"] == r["sid"] and a["typ"] == "soc_access" and r["typ"] == "soc_refresh"
    sess = await rt.container.soc_sessions.get(a["sid"])
    assert sess["username"] == "lead2" and sess["role"] == "soc_lead" and sess["refresh_jti"] == r["jti"]
    assert 0 < await rt.container.redis.ttl(f"socsess:{a['sid']}") <= 7 * 24 * 3600
    assert (await client.get("/api/v1/soc/auth/me", headers=bearer(tok))).status_code == 200


@pytest.mark.asyncio
async def test_logout_revokes_access_and_refresh_immediately_and_is_audited(client, rt):
    tok = await login(client)
    assert (await client.post("/api/v1/soc/auth/logout", headers=bearer(tok))).status_code == 200
    assert (await client.get("/api/v1/soc/alerts", headers=bearer(tok))).status_code == 401
    assert (await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": tok["refresh_token"]})).status_code == 401
    assert (await client.post("/api/v1/soc/auth/logout", headers=bearer(tok))).status_code == 200   # idempotent
    assert (await client.post("/api/v1/soc/auth/logout")).status_code == 401
    assert (await events(rt, "lead2")).count("soc.logout") == 1
    assert await chain_ok(rt)


@pytest.mark.asyncio
async def test_logout_of_one_session_keeps_the_operators_other_sessions(client):
    a, b = await login(client), await login(client)
    await client.post("/api/v1/soc/auth/logout", headers=bearer(a))
    assert (await client.get("/api/v1/soc/alerts", headers=bearer(a))).status_code == 401
    assert (await client.get("/api/v1/soc/alerts", headers=bearer(b))).status_code == 200


@pytest.mark.asyncio
async def test_refresh_rotates_and_the_new_pair_works(client, rt):
    tok = await login(client)
    new = (await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": tok["refresh_token"]})).json()
    assert new["refresh_token"] != tok["refresh_token"] and new["access_token"] != tok["access_token"]
    assert (await client.get("/api/v1/soc/alerts", headers=bearer(new))).status_code == 200
    again = await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": new["refresh_token"]})
    assert again.status_code == 200
    assert "soc.refresh" in await events(rt, "lead2")


@pytest.mark.asyncio
async def test_reusing_an_old_refresh_token_revokes_the_whole_session(client, rt):
    tok = await login(client)
    new = (await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": tok["refresh_token"]})).json()
    reuse = await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": tok["refresh_token"]})
    assert reuse.status_code == 401 and "already used" in reuse.json()["detail"]
    # every token of that session is now dead, including the legitimately rotated pair
    assert (await client.get("/api/v1/soc/alerts", headers=bearer(new))).status_code == 401
    assert (await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": new["refresh_token"]})).status_code == 401
    assert "soc.refresh_reuse" in await events(rt, "lead2")
    assert await chain_ok(rt)


@pytest.mark.asyncio
async def test_deactivation_ends_sessions_and_reactivation_does_not_revive_them(client, rt):
    tok = await login(client, "analyst2")
    async with rt.container.write() as s:
        (await s.get(SocOperator, "analyst2")).is_active = False
    assert (await client.get("/api/v1/soc/alerts", headers=bearer(tok))).status_code == 401
    assert "soc.session_revoked" in await events(rt, "analyst2")
    async with rt.container.write() as s:
        (await s.get(SocOperator, "analyst2")).is_active = True
    assert (await client.get("/api/v1/soc/alerts", headers=bearer(tok))).status_code == 401
    assert (await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": tok["refresh_token"]})).status_code == 401
    assert (await client.get("/api/v1/soc/alerts", headers=bearer(await login(client, "analyst2")))).status_code == 200


@pytest.mark.asyncio
async def test_deactivation_also_blocks_refresh_directly(client, rt):
    tok = await login(client, "analyst2")
    async with rt.container.write() as s:
        (await s.get(SocOperator, "analyst2")).is_active = False
    assert (await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": tok["refresh_token"]})).status_code == 401


@pytest.mark.asyncio
@pytest.mark.parametrize("new_role", ["soc_analyst", "admin"])
async def test_any_role_change_invalidates_the_session(client, rt, new_role):
    tok = await login(client, "lead2")
    async with rt.container.write() as s:
        (await s.get(SocOperator, "lead2")).role = new_role
    assert (await client.get("/api/v1/soc/alerts", headers=bearer(tok))).status_code == 401
    assert (await client.post("/api/v1/soc/auth/refresh", json={"refresh_token": tok["refresh_token"]})).status_code == 401
    fresh = await login(client, "lead2")
    assert fresh["operator"]["role"] == new_role
    me = (await client.get("/api/v1/soc/auth/me", headers=bearer(fresh))).json()
    assert me["role"] == new_role


@pytest.mark.asyncio
async def test_tokens_without_a_session_id_are_refused(client, rt):
    now = datetime.now(timezone.utc)
    old = jwt.encode({"sub": "lead2", "role": "soc_lead", "org": None, "typ": "soc_access", "jti": "x",
                      "iat": int(now.timestamp()), "exp": int((now + timedelta(minutes=5)).timestamp())},
                     rt.container.settings.SECRET_KEY, algorithm="HS256")
    r = await client.get("/api/v1/soc/alerts", headers={"Authorization": "Bearer " + old})
    assert r.status_code == 401 and "sign in again" in r.json()["detail"]


@pytest.mark.asyncio
async def test_forged_role_claim_has_no_effect(client, rt):
    tok = await login(client, "analyst2")
    claims = jwt.decode(tok["access_token"], rt.container.settings.SECRET_KEY, algorithms=["HS256"])
    claims["role"] = "admin"                                   # validly signed but claiming a different role
    forged = jwt.encode(claims, rt.container.settings.SECRET_KEY, algorithm="HS256")
    r = await client.put("/api/v1/soc/policy", headers={"Authorization": "Bearer " + forged},
                         json={"yaml": "version: 1 # x"})
    assert r.status_code == 403                                # role comes from the database, not the token


@pytest.mark.asyncio
async def test_self_action_rule_uses_the_current_employee_identity(client, rt):
    tok = await login(client, "lead2")                          # lead2 has no employee identity yet
    async with rt.container.write() as s:
        (await s.get(SocOperator, "lead2")).org_user_id = "BOB0002"
    r = await client.post("/api/v1/soc/actions/force-mfa", headers=bearer(tok), json={"user_id": "BOB0002"})
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_service_or_lead_routes_use_the_session_check(client, rt):
    tok = await login(client, "lead2")
    await client.post("/api/v1/soc/auth/logout", headers=bearer(tok))
    assert (await client.post("/api/v1/soc/ingest/alert", headers=bearer(tok), json=alert_payload("BOB0002"))).status_code == 401
    assert (await client.post("/api/v1/soc/ingest/alert", headers=SERVICE, json=alert_payload("BOB0002"))).status_code == 200


@pytest.mark.asyncio
async def test_employee_sessions_are_independent_of_soc_sessions(client, rt):
    emp = (await client.post("/api/v1/iam/auth/login", json={"user_id": "BOB0002", "password": PASSWORD,
                                                             "device_id": "PC-BOB0002", "ip": ""})).json()
    eh = {"Authorization": "Bearer " + emp["access_token"]}
    soc = await login(client, "lead2")
    await client.post("/api/v1/soc/auth/logout", headers=bearer(soc))
    assert (await client.get("/api/v1/iam/auth/me", headers=eh)).status_code == 200      # untouched by SOC logout
    await client.post("/api/v1/iam/auth/logout", headers=eh)
    soc2 = await login(client, "lead2")
    assert (await client.get("/api/v1/iam/auth/me", headers=eh)).status_code == 401
    assert (await client.get("/api/v1/soc/alerts", headers=bearer(soc2))).status_code == 200
    soc_keys = [k async for k in rt.container.redis.scan_iter("socsess:*")]
    emp_keys = [k async for k in rt.container.redis.scan_iter("sess:*")]
    assert soc_keys and not set(soc_keys) & set(emp_keys)
