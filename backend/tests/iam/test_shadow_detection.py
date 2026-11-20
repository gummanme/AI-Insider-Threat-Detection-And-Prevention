"""Phase B: deployed model runtime and shadow-mode detection. Shadow scoring must never alert, change risk or enforce."""
import json
import shutil
from pathlib import Path

import numpy as np
import pytest
from sqlalchemy import func, select

from backend.app.application.detection.shadow import ShadowScoringService
from backend.app.config import Settings
from backend.app.domain.detection.test_data import is_test_alert
from backend.app.infrastructure.iam.db_models import (
    AuditLogEntry, EnforcementAction, OrgUser, ShadowScore, SocAlert, UserRestriction,
)
from backend.app.infrastructure.ml.isolation_forest_runtime import ArtifactError, IsolationForestRuntime
from backend.tests.iam.conftest import SERVICE, soc_token

ROOT = Path(__file__).resolve().parents[3]
MANIFEST = ROOT / "models" / "deployed" / "if_nopsych-v1.manifest.json"
pytestmark = pytest.mark.skipif(not MANIFEST.exists(), reason="deployed model not built (scripts/build_deployed_model.py)")

NORMAL = {"total_events": 12, "login_count": 1, "logout_count": 1, "file_access_count": 0, "usb_connect_count": 0,
          "usb_disconnect_count": 0, "email_sent_count": 8, "after_hours_events": 0, "weekend_events": 0,
          "session_duration_minutes": 540, "unique_pcs": 1}
ODD = {"total_events": 400, "login_count": 1, "logout_count": 0, "file_access_count": 250, "usb_connect_count": 30,
       "usb_disconnect_count": 30, "email_sent_count": 90, "after_hours_events": 400, "weekend_events": 400,
       "session_duration_minutes": 1400, "unique_pcs": 1}


@pytest.fixture(scope="module")
def runtime():
    return IsolationForestRuntime.load(MANIFEST)


def test_runtime_scores_and_calibrates(runtime):
    s = runtime.score(runtime.vectorize([NORMAL, ODD]))
    r = runtime.risk(s)
    assert s[1] > s[0]
    assert r[0] < 40 <= r[1]
    p = runtime.manifest["calibration"]["points"]
    assert list(runtime.risk(np.array([p["alert"], p["high"]]))) == [40.0, 70.0]
    grid = np.linspace(p["min"] - 0.1, p["max"] + 0.1, 200)
    assert np.all(np.diff(runtime.risk(grid)) >= 0), "calibration must be monotonic"


def test_missing_feature_is_rejected_not_zero_filled(runtime):
    bad = dict(NORMAL)
    bad.pop("email_sent_count")
    with pytest.raises(ValueError, match="email_sent_count"):
        runtime.vectorize([bad])


def test_tampered_artifact_is_refused(tmp_path):
    for f in MANIFEST.parent.glob("if_nopsych-v1.*"):
        if f.suffix != ".joblib":
            shutil.copy(f, tmp_path / f.name)
    npz = tmp_path / "if_nopsych-v1.npz"
    data = bytearray(npz.read_bytes())
    data[-10] ^= 0xFF
    npz.write_bytes(bytes(data))
    with pytest.raises(ArtifactError, match="sha256"):
        IsolationForestRuntime.load(tmp_path / MANIFEST.name)


def test_runtime_reproduces_the_evaluated_scores(runtime):
    pd = pytest.importorskip("pandas")
    ref_path = ROOT / "results" / "scores" / "time" / "if_nopsych" / "seed0.parquet"
    feats_path = ROOT / "datasets" / "processed" / "isolation_forest_features.parquet"
    if not (ref_path.exists() and feats_path.exists()):
        pytest.skip("evaluation scores or features not present")
    ref = pd.read_parquet(ref_path).head(2000)
    feats = pd.read_parquet(feats_path, columns=["session_id", *runtime.features])
    df = ref.merge(feats, on="session_id")
    got = runtime.score(df[runtime.features].to_numpy(dtype=np.float64))
    assert len(df) == 2000
    assert float(np.abs(got - df["score"].to_numpy()).max()) < 1e-9


def test_active_mode_cannot_be_configured():
    with pytest.raises(ValueError, match="shadow"):
        Settings(_env_file=None, DETECTION_MODE="active")
    assert Settings(_env_file=None, DETECTION_MODE="off").DETECTION_MODE == "off"


def test_test_alert_classifier():
    assert is_test_alert(126, "soc_latency", "lat-X-1")
    assert is_test_alert(181, "Employee workspace DLP rules", "portal-abc")
    assert is_test_alert(None, "x", "e2e-BWP0202-1")
    assert not is_test_alert(5, "IF+LSTM+GNN+CNN fusion (1/3 base models agree)", "5f3a-session-uuid")
    assert not is_test_alert(200, "Employee workspace DLP rules", "portal-later")


def _batch(n_odd=1, n_normal=2, user="BOB0002", prefix="s"):
    rows = [{"session_id": f"{prefix}-odd-{i}", "user": user, "pc": f"PC-{user}", "start": "2010-11-02T08:00:00",
             "end": "2010-11-02T23:00:00", "features": ODD} for i in range(n_odd)]
    rows += [{"session_id": f"{prefix}-ok-{i}", "user": user, "pc": f"PC-{user}", "start": "2010-11-02T08:00:00",
              "end": "2010-11-02T17:00:00", "features": NORMAL} for i in range(n_normal)]
    return rows


async def _counts(rt):
    async with rt.container.read() as s:
        return {m.__tablename__: (await s.execute(select(func.count()).select_from(m))).scalar_one()
                for m in (SocAlert, EnforcementAction, UserRestriction, AuditLogEntry, ShadowScore)}


@pytest.mark.asyncio
async def test_shadow_scoring_records_but_never_alerts_or_enforces(client, rt, runtime):
    rt.shadow = ShadowScoringService(runtime, rt.container.policy_engine)
    async with rt.container.write() as s:
        await rt.shadow.register(s)
    before = await _counts(rt)
    r = await client.post("/api/v1/detection/shadow/score", headers=SERVICE,
                          json={"source": "test", "sessions": _batch(), "include_results": True})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mode"] == "shadow" and body["stored"] == 3 and body["would_alert"] == 1
    odd = next(x for x in body["results"] if x["would_alert"])
    assert odd["risk"] >= 70 and odd["would_actions"], "the policy's plan is recorded"
    after = await _counts(rt)
    assert after["shadow_scores"] == before["shadow_scores"] + 3
    for t in ("soc_alerts", "enforcement_actions", "user_restrictions", "audit_log"):
        assert after[t] == before[t], f"shadow scoring changed {t}"
    assert await rt.container.redis.exists("risk:BOB0002") == 0
    async with rt.container.read() as s:
        assert (await s.get(OrgUser, "BOB0002")).account_state == "active"
    # idempotent per (session, model version)
    again = (await client.post("/api/v1/detection/shadow/score", headers=SERVICE,
                               json={"source": "test", "sessions": _batch()})).json()
    assert again["stored"] == 0 and again["duplicates"] == 3


@pytest.mark.asyncio
async def test_shadow_endpoints_require_the_right_caller(client, rt, runtime):
    rt.shadow = ShadowScoringService(runtime, rt.container.policy_engine)
    payload = {"source": "test", "sessions": _batch(prefix="auth")}
    assert (await client.post("/api/v1/detection/shadow/score", json=payload)).status_code == 401
    analyst = await soc_token(client, "analyst1")
    assert (await client.post("/api/v1/detection/shadow/score", headers=analyst, json=payload)).status_code == 403
    lead = await soc_token(client, "lead1")
    assert (await client.post("/api/v1/detection/shadow/score", headers=lead, json=payload)).status_code == 200
    assert (await client.get("/api/v1/detection/shadow/summary")).status_code == 401
    summ = (await client.get("/api/v1/detection/shadow/summary", headers=analyst)).json()
    assert summ["mode"] == "shadow" and summ["sessions"] >= 3
    model = (await client.get("/api/v1/detection/model", headers=analyst)).json()
    assert model["loaded"] and model["version"] == "if_nopsych-v1" and model["training"]["labels_used_for_fitting"] is False
    bad = {"source": "bogus", "sessions": _batch(prefix="bad")}
    assert (await client.post("/api/v1/detection/shadow/score", headers=SERVICE, json=bad)).status_code == 422


@pytest.mark.asyncio
async def test_without_a_model_shadow_is_off_and_nothing_breaks(client, rt):
    rt.shadow = None
    assert (await client.post("/api/v1/detection/shadow/score", headers=SERVICE,
                              json={"sessions": _batch(prefix="off")})).status_code == 503
    analyst = await soc_token(client, "analyst1")
    assert (await client.get("/api/v1/detection/model", headers=analyst)).json()["loaded"] is False
