"""D3.2: WebSocket authentication with short-lived, single-use, origin-bound tickets; no credentials in URLs or logs."""
import logging
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend.app.main import app
from backend.tests.iam.conftest import PASSWORD

ORIGIN = "http://testserver"            # TestClient's own origin (Host: testserver) -> same-origin, allowed


async def login(client, user="lead2"):
    r = await client.post("/api/v1/soc/auth/login", json={"username": user, "password": PASSWORD})
    assert r.status_code == 200
    return r.json()


async def ticket(client, tok, origin=ORIGIN):
    headers = {"Authorization": "Bearer " + tok["access_token"]}
    if origin:
        headers["Origin"] = origin
    r = await client.post("/api/v1/soc/ws-ticket", headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def connect(t=None, origin=ORIGIN, url="/api/v1/soc/ws", message=None):
    """('hello', data) | ('closed', code). TestClient is used without its lifespan (the rt fixture's runtime stays)."""
    headers = {"origin": origin} if origin else {}
    try:
        with TestClient(app).websocket_connect(url, headers=headers) as ws:
            if message is not None:
                ws.send_json(message)
            elif t is not None:
                ws.send_json({"type": "auth", "ticket": t})
            first = ws.receive_json()
            return first["type"], first.get("data")
    except WebSocketDisconnect as exc:
        return "closed", exc.code


@pytest.mark.asyncio
async def test_valid_ticket_opens_the_feed(client):
    t = await ticket(client, await login(client))
    assert t["expires_in"] == 30
    kind, data = connect(t["ticket"])
    assert kind == "hello" and data["operator"] == "lead2" and data["role"] == "soc_lead"


@pytest.mark.asyncio
async def test_ticket_is_single_use(client):
    t = await ticket(client, await login(client))
    assert connect(t["ticket"])[0] == "hello"
    assert connect(t["ticket"]) == ("closed", 4401)                 # replay refused


@pytest.mark.asyncio
async def test_ticket_expires(client, rt):
    rt.container.settings = rt.container.settings.model_copy(update={"SOC_WS_TICKET_SECONDS": 1})
    t = await ticket(client, await login(client))
    assert t["expires_in"] == 1
    time.sleep(1.6)
    assert connect(t["ticket"]) == ("closed", 4401)


@pytest.mark.asyncio
async def test_unknown_or_malformed_auth_message_is_refused(client):
    await login(client)
    assert connect("not-a-real-ticket") == ("closed", 4401)
    assert connect(message={"type": "hello", "ticket": "x"}) == ("closed", 4401)
    assert connect(message={"type": "auth"}) == ("closed", 4401)


@pytest.mark.asyncio
async def test_no_auth_message_times_out(client, rt):
    rt.container.settings = rt.container.settings.model_copy(update={"SOC_WS_AUTH_TIMEOUT_SECONDS": 0.2})
    assert connect() == ("closed", 4401)


@pytest.mark.asyncio
async def test_origin_is_validated(client):
    tok = await login(client)
    assert connect((await ticket(client, tok))["ticket"], origin=None) == ("closed", 4403)
    assert connect((await ticket(client, tok))["ticket"], origin="http://evil.example") == ("closed", 4403)
    # ticket issued to one allowed origin cannot be used from another allowed origin
    t = await ticket(client, tok, origin="http://localhost:5173")
    assert connect(t["ticket"], origin=ORIGIN) == ("closed", 4401)
    t = await ticket(client, tok, origin="http://localhost:5173")
    assert connect(t["ticket"], origin="http://localhost:5173")[0] == "hello"


@pytest.mark.asyncio
async def test_old_token_in_url_and_ticket_in_url_are_refused(client):
    tok = await login(client)
    assert connect(url="/api/v1/soc/ws?token=" + tok["access_token"]) == ("closed", 4401)
    t = await ticket(client, tok)
    assert connect(url="/api/v1/soc/ws?ticket=" + t["ticket"]) == ("closed", 4401)
    assert connect(t["ticket"])[0] == "hello"                       # that ticket was never consumed by the URL attempt


@pytest.mark.asyncio
async def test_ticket_needs_a_live_session(client):
    tok = await login(client)
    assert (await client.post("/api/v1/soc/ws-ticket")).status_code == 401
    t = await ticket(client, tok)
    await client.post("/api/v1/soc/auth/logout", headers={"Authorization": "Bearer " + tok["access_token"]})
    assert connect(t["ticket"]) == ("closed", 4401)                 # session ended between issue and use
    assert (await client.post("/api/v1/soc/ws-ticket",
                              headers={"Authorization": "Bearer " + tok["access_token"]})).status_code == 401


@pytest.mark.asyncio
async def test_open_socket_closes_when_the_session_ends(client, rt):
    rt.container.settings = rt.container.settings.model_copy(update={"SOC_WS_RECHECK_SECONDS": 0.2})
    tok = await login(client)
    t = await ticket(client, tok)
    await_logout = {"done": False}
    with TestClient(app).websocket_connect("/api/v1/soc/ws", headers={"origin": ORIGIN}) as ws:
        ws.send_json({"type": "auth", "ticket": t["ticket"]})
        assert ws.receive_json()["type"] == "hello"
        sid = __import__("jwt").decode(tok["access_token"], options={"verify_signature": False})["sid"]
        await rt.container.soc_sessions.revoke(sid)                  # e.g. logout / deactivation elsewhere
        await_logout["done"] = True
        with pytest.raises(WebSocketDisconnect) as exc:
            for _ in range(50):
                ws.receive_json()
        assert exc.value.code == 4401


@pytest.mark.asyncio
async def test_only_a_hash_of_the_ticket_is_stored(client, rt):
    t = (await ticket(client, await login(client)))["ticket"]
    keys = [k.decode() if isinstance(k, bytes) else k async for k in rt.container.redis.scan_iter("wsticket:*")]
    assert keys and all(t not in k for k in keys)
    for k in keys:
        raw = await rt.container.redis.get(k)
        assert t.encode() not in raw


def test_log_filter_redacts_credentials():
    from backend.app.infrastructure.logging.logger import RedactSecretsFilter, redact
    samples = {
        '127.0.0.1:5 - "WebSocket /api/v1/soc/ws?token=eyJabcdef.ghijklmn.opqrstuv" [accepted]': "token=[REDACTED]",
        "GET /api/v1/soc/ws?ticket=AbC_123-xyz&x=1": "ticket=[REDACTED]&x=1",
        "Authorization: Bearer abc.def.ghi": "Bearer [REDACTED]",
        "a eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.abcdefgh b": "[REDACTED_JWT]",
    }
    for raw, expected in samples.items():
        assert expected in redact(raw) and "eyJhbGci" not in redact(raw)
    assert redact("decode=keep barcode=keep") == "decode=keep barcode=keep"
    rec = logging.LogRecord("uvicorn.error", logging.INFO, __file__, 1, '%s - "WebSocket %s" [accepted]',
                            ("127.0.0.1:1", "/api/v1/soc/ws?token=SECRETVALUE123"), None)
    RedactSecretsFilter().filter(rec)
    assert "SECRETVALUE123" not in rec.getMessage() and "token=[REDACTED]" in rec.getMessage()
    rec2 = logging.LogRecord("app", logging.INFO, __file__, 1, {"event": "x", "url": "/a?ticket=T0P"}, None, None)
    RedactSecretsFilter().filter(rec2)
    assert rec2.msg["url"] == "/a?ticket=[REDACTED]"


def test_the_app_log_handler_has_the_redaction_filter():
    """setup_logging() (what the server runs at start-up) puts the filter on the handler used by root and uvicorn.
    Pytest replaces logging handlers, so the global state is saved and restored around the call."""
    from backend.app.infrastructure.logging.logger import RedactSecretsFilter, setup_logging
    names = ("", "uvicorn", "uvicorn.error", "uvicorn.access")
    saved = {n: (logging.getLogger(n).handlers[:], logging.getLogger(n).propagate, logging.getLogger(n).level)
             for n in names}
    try:
        setup_logging()
        for name in names:
            handlers = logging.getLogger(name).handlers
            assert handlers and all(any(isinstance(f, RedactSecretsFilter) for f in h.filters)
                                    for h in handlers), name or "root"
    finally:
        for n, (h, p, lvl) in saved.items():
            lg = logging.getLogger(n)
            lg.handlers, lg.propagate = h, p
            lg.setLevel(lvl)
