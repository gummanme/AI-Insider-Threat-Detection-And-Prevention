"""Phase C1/C2: online session builder (parity with the offline pipeline) and event ingestion in shadow mode."""
from datetime import datetime
from pathlib import Path

import fakeredis
import numpy as np
import pytest
from sqlalchemy import func, select

from backend.app.application.detection.sessions import RedisOpenSessionStore, SessionBuilder, session_id_for
from backend.app.application.detection.shadow import ShadowScoringService
from backend.app.infrastructure.iam.db_models import EnforcementAction, ShadowScore, SocAlert, UserRestriction
from backend.app.infrastructure.ml.isolation_forest_runtime import IsolationForestRuntime
from backend.tests.iam.conftest import SERVICE, soc_token

ROOT = Path(__file__).resolve().parents[3]
MANIFEST = ROOT / "models" / "deployed" / "if_nopsych-v1.manifest.json"


def ev(ts, etype, user="U1", pc="PC-1"):
    return {"ts": datetime.fromisoformat(ts), "type": etype, "user": user, "pc": pc}


@pytest.fixture
def builder():
    return SessionBuilder(RedisOpenSessionStore(fakeredis.FakeAsyncRedis()))


@pytest.mark.asyncio
async def test_logon_events_logoff_make_one_session(builder):
    r = await builder.process([
        ev("2010-11-06T18:30:00", "logon"), ev("2010-11-06T18:45:00", "file_access"),
        ev("2010-11-06T19:10:00", "device_connect"), ev("2010-11-06T19:20:00", "email_sent"),
        ev("2010-11-06T19:30:00", "logoff")])
    assert len(r.closed) == 1
    c = r.closed[0]
    assert c["session_id"] == session_id_for("U1", "PC-1", datetime(2010, 11, 6, 18, 30))
    f = c["features"]
    assert f["total_events"] == 5 and f["login_count"] == 1 and f["logout_count"] == 1
    assert f["file_access_count"] == 1 and f["usb_connect_count"] == 1 and f["email_sent_count"] == 1
    assert f["after_hours_events"] == 3          # 19:10, 19:20, 19:30 (hour >= 19)
    assert f["weekend_events"] == 5              # 2010-11-06 is a Saturday
    assert f["session_duration_minutes"] == 60.0 and f["unique_pcs"] == 1
    assert await builder.open_count() == 0


@pytest.mark.asyncio
async def test_next_logon_closes_implicitly_and_same_time_events_join_the_new_session(builder):
    r = await builder.process([
        ev("2010-11-02T09:00:00", "logon"), ev("2010-11-02T09:30:00", "file_access"),
        ev("2010-11-02T10:00:00", "file_access"), ev("2010-11-02T10:00:00", "logon")])
    assert len(r.closed) == 1
    assert r.closed[0]["features"]["total_events"] == 2           # logon + the 09:30 file; 10:00 file -> new session
    assert r.closed[0]["end"] == "2010-11-02T10:00:00"
    flushed = await builder.flush()
    assert len(flushed) == 1 and flushed[0]["features"]["total_events"] == 2 and flushed[0]["end"] is None


@pytest.mark.asyncio
async def test_events_outside_sessions_are_not_used_and_state_survives_batches(builder):
    r1 = await builder.process([ev("2010-11-02T08:00:00", "email_sent"), ev("2010-11-02T09:00:00", "logon"),
                                ev("2010-11-02T09:05:00", "email_sent")])
    assert r1.outside_session == 1 and not r1.closed and await builder.open_count() == 1
    r2 = await builder.process([ev("2010-11-02T12:00:00", "logoff"), ev("2010-11-02T12:30:00", "file_access"),
                                ev("2010-11-02T12:31:00", "http_visit")])
    assert len(r2.closed) == 1 and r2.closed[0]["features"]["total_events"] == 3
    assert r2.outside_session == 1 and r2.ignored_type == 1


@pytest.mark.asyncio
async def test_timezone_aware_timestamps_are_rejected(builder):
    with pytest.raises(ValueError, match="time-zone"):
        await builder.process([{"ts": datetime.fromisoformat("2010-11-02T09:00:00+00:00"), "type": "logon",
                                "user": "U1", "pc": "PC-1"}])


@pytest.mark.asyncio
async def test_parity_with_offline_features_on_one_day(builder):
    pd = pytest.importorskip("pandas")
    pq = pytest.importorskip("pyarrow.parquet")
    tl = ROOT / "datasets" / "processed" / "master_timeline.parquet"
    lab = ROOT / "results" / "labels" / "session_labels.parquet"
    feats = ROOT / "datasets" / "processed" / "isolation_forest_features.parquet"
    if not (tl.exists() and lab.exists() and feats.exists()):
        pytest.skip("processed CERT data not present")
    w0, w1 = pd.Timestamp("2010-11-03"), pd.Timestamp("2010-11-04")
    t = pq.read_table(tl, columns=["timestamp", "user", "pc", "event_type"],
                      filters=[("timestamp", ">=", w0), ("timestamp", "<", w1)]).to_pandas()
    events = [{"ts": a.to_pydatetime(), "type": e, "user": u, "pc": p}
              for a, u, p, e in zip(t["timestamp"], t["user"], t["pc"], t["event_type"])]
    closed = (await builder.process(events)).closed
    on = pd.DataFrame([{"user": c["user"], "pc": c["pc"], "start": pd.Timestamp(c["start"]), **c["features"]} for c in closed])
    L = pd.read_parquet(lab, columns=["session_id", "user", "pc", "start", "end"])
    L = L[(L["start"] >= w0) & L["end"].notna() & (L["end"] < w1)]
    F = ["total_events", "login_count", "logout_count", "file_access_count", "usb_connect_count", "usb_disconnect_count",
         "email_sent_count", "after_hours_events", "weekend_events", "session_duration_minutes", "unique_pcs"]
    off = L.merge(pd.read_parquet(feats, columns=["session_id", *F]), on="session_id")
    m = off.merge(on, on=["user", "pc", "start"], suffixes=("_off", "_on"))
    assert len(off) > 500 and len(m) == len(off)
    for f in F:
        assert float(np.abs(m[f + "_off"] - m[f + "_on"]).max()) < 1e-9, f


pytestmark_model = pytest.mark.skipif(not MANIFEST.exists(), reason="deployed model not built")


@pytestmark_model
@pytest.mark.asyncio
async def test_event_api_scores_closed_sessions_in_shadow_only(client, rt):
    rt.shadow = ShadowScoringService(IsolationForestRuntime.load(MANIFEST), rt.container.policy_engine,
                                     SessionBuilder(RedisOpenSessionStore(rt.container.redis)))
    async with rt.container.write() as s:
        await rt.shadow.register(s)
    events = [{"user": "BOB0002", "pc": "PC-BOB0002", "ts": "2010-11-02T08:00:00", "type": "logon"},
              {"user": "BOB0002", "pc": "PC-BOB0002", "ts": "2010-11-02T08:10:00", "type": "email_sent"},
              {"user": "BOB0002", "pc": "PC-BOB0002", "ts": "2010-11-02T17:00:00", "type": "logoff"},
              {"user": "EVE0005", "pc": "PC-EVE0005", "ts": "2010-11-02T22:00:00", "type": "logon"}]

    async def counts():
        async with rt.container.read() as s:
            return [(await s.execute(select(func.count()).select_from(m))).scalar_one()
                    for m in (SocAlert, EnforcementAction, UserRestriction, ShadowScore)]
    before = await counts()
    r = await client.post("/api/v1/detection/events", headers=SERVICE, json={"source": "event_replay", "events": events})
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["mode"] == "shadow" and b["sessions_closed"] == 1 and b["stored"] == 1
    analyst = await soc_token(client, "analyst1")
    assert (await client.get("/api/v1/detection/sessions/open", headers=analyst)).json()["open_sessions"] == 1
    f = (await client.post("/api/v1/detection/sessions/flush", headers=SERVICE, json={"source": "event_replay"})).json()
    assert f["sessions_closed"] == 1 and f["stored"] == 1
    after = await counts()
    assert after[:3] == before[:3], "shadow event scoring must not create alerts, actions or restrictions"
    assert after[3] == before[3] + 2
    assert await rt.container.redis.exists("risk:BOB0002") == 0
    async with rt.container.read() as s:
        src = set((await s.execute(select(ShadowScore.source))).scalars().all())
    assert src == {"event_replay"}


@pytestmark_model
@pytest.mark.asyncio
async def test_event_api_auth_and_validation(client, rt):
    rt.shadow = ShadowScoringService(IsolationForestRuntime.load(MANIFEST), rt.container.policy_engine,
                                     SessionBuilder(RedisOpenSessionStore(rt.container.redis)))
    body = {"source": "event_replay", "events": [{"user": "BOB0002", "pc": "PC-1", "ts": "2010-11-02T08:00:00",
                                                  "type": "logon"}]}
    assert (await client.post("/api/v1/detection/events", json=body)).status_code == 401
    analyst = await soc_token(client, "analyst1")
    assert (await client.post("/api/v1/detection/events", headers=analyst, json=body)).status_code == 403
    assert (await client.post("/api/v1/detection/events", headers=SERVICE,
                              json={**body, "source": "cert_replay"})).status_code == 422
    tz = {"source": "event_replay", "events": [{**body["events"][0], "ts": "2010-11-02T08:00:00Z"}]}
    assert (await client.post("/api/v1/detection/events", headers=SERVICE, json=tz)).status_code == 422
