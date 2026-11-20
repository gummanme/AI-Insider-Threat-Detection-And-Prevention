"""Phase B, step B2: build the deployable detection model from the leak-free evaluation pipeline.

    .venv-eval/Scripts/python scripts/build_deployed_model.py

Trains exactly the evaluated detector `if_nopsych` (Isolation Forest, 200 trees, contamination 0.02, the 11 session
features without psychometrics), seed 0, on sessions that START BEFORE the cutoff 2010-11-01 only (eval/common.py),
then:
  1. verifies that its test-period scores reproduce results/scores/time/if_nopsych/seed0.parquet (the evaluated run);
  2. derives the alert calibration from TRAINING scores only (no test data, no labels);
  3. records label-based test-period metrics (from eval/common.py, same definitions as the paper) for reference;
  4. writes models/deployed/<version>.joblib and <version>.manifest.json (sha256 of the artifact, features,
     cutoff, calibration, evidence), which the backend verifies before loading.
Nothing in the database is touched.
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))
from common import CUTOFF, IF_FEATURES, PROC, PSYCH, RES, labels, pr_auc, roc_auc, session_metrics  # noqa: E402
sys.path.insert(0, str(ROOT))
from backend.app.infrastructure.ml.isolation_forest_runtime import IsolationForestRuntime, export_sklearn_forest  # noqa: E402

VERSION = "if_nopsych-v1"
FEATURES = [c for c in IF_FEATURES if c not in PSYCH]          # 11 features, as evaluated
SEED = 0
OUT = ROOT / "models" / "deployed"

# Alert calibration, from training-score quantiles only:
#   score < q(0.98)  -> 0..39   (below the contamination threshold: no alert)
#   q(0.98)..q(0.998)-> 40..69  (alert, 'monitor' tier)
#   >= q(0.998)      -> 70..100 (top 0.2% of training sessions)
CAL_QUANTILES = {"alert": 0.98, "high": 0.998}


def main() -> None:
    t0 = time.time()
    lab = labels()
    feats = pd.read_parquet(PROC / "isolation_forest_features.parquet")
    X = lab[["session_id"]].merge(feats, on="session_id", how="left")[FEATURES].to_numpy(dtype=np.float64)
    tr = (lab["start"] < CUTOFF).to_numpy()
    te = ~tr
    assert not np.isnan(X).any(), "missing features"

    m = IsolationForest(n_estimators=200, contamination=0.02, max_samples="auto", random_state=SEED, n_jobs=-1)
    m.fit(X[tr])
    s_tr = -m.score_samples(X[tr])
    s_te = -m.score_samples(X[te])

    # 1. reproduction of the evaluated run
    ref = pd.read_parquet(RES / "scores" / "time" / "if_nopsych" / f"seed{SEED}.parquet")
    got = pd.DataFrame({"session_id": lab.loc[te, "session_id"].to_numpy(), "score_new": s_te})
    cmp = ref.merge(got, on="session_id", how="inner")
    max_diff = float(np.abs(cmp["score"] - cmp["score_new"]).max())
    reproduced = len(cmp) == len(ref) == int(te.sum()) and max_diff < 1e-9
    print(f"reproduction: {len(cmp)} sessions, max |diff| = {max_diff:.2e} -> {'OK' if reproduced else 'MISMATCH'}")
    if not reproduced:
        sys.exit("The rebuilt model does not reproduce the evaluated scores; nothing written.")

    # 2. calibration (training scores only)
    q = {k: float(np.quantile(s_tr, v)) for k, v in CAL_QUANTILES.items()}
    cal = {"method": "piecewise-linear on training-score quantiles", "quantiles": CAL_QUANTILES,
           "points": {"min": float(s_tr.min()), "alert": q["alert"], "high": q["high"], "max": float(s_tr.max())},
           "bands": {"no_alert": [0, 39], "alert": [40, 69], "high": [70, 100]}}

    # 3. label-based reference metrics on the test period (never used for fitting or calibration)
    y = lab.loc[te, "y"].to_numpy().astype(int)
    met = session_metrics(y, s_te)
    user_df = pd.DataFrame({"user": lab.loc[te, "user"].to_numpy(), "s": s_te, "y": y}).groupby("user").max()
    user = {"pr_auc": pr_auc(user_df["y"].to_numpy(), user_df["s"].to_numpy()),
            "roc_auc": roc_auc(user_df["y"].to_numpy(), user_df["s"].to_numpy()), "users": int(len(user_df)),
            "insiders": int(user_df["y"].sum())}
    alert_rate_te = float((s_te >= q["alert"]).mean())
    high_rate_te = float((s_te >= q["high"]).mean())

    OUT.mkdir(parents=True, exist_ok=True)
    art = OUT / f"{VERSION}.joblib"
    joblib.dump(m, art)
    sha = hashlib.sha256(art.read_bytes()).hexdigest()
    manifest = {
        "version": VERSION, "algorithm": "sklearn.ensemble.IsolationForest",
        "params": {"n_estimators": 200, "contamination": 0.02, "max_samples": "auto", "random_state": SEED},
        "features": FEATURES, "score": "-score_samples(x) (higher = more anomalous)",
        "training": {"protocol": "time-ordered", "cutoff": str(CUTOFF.date()), "rule": "session start < cutoff",
                     "sessions": int(tr.sum()), "malicious_in_training": int(lab.loc[tr, "y"].sum()),
                     "labels_used_for_fitting": False},
        "calibration": cal,
        "reproduces": {"file": f"results/scores/time/if_nopsych/seed{SEED}.parquet", "sessions": len(cmp),
                       "max_abs_diff": max_diff},
        "reference_metrics_test_period": {
            "sessions": int(te.sum()), "malicious": int(y.sum()), "session": met, "user_level_max_score": user,
            "would_alert_rate": alert_rate_te, "would_high_rate": high_rate_te,
            "note": "label-based, for reference only; same definitions as eval/common.py and the paper"},
        "artifact": {"file": art.name, "sha256": sha, "bytes": art.stat().st_size},
        "environment": {"python": sys.version.split()[0], "sklearn": sklearn.__version__, "numpy": np.__version__},
        "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "status": "shadow",
    }
    # Backend artifact: plain arrays (.npz, no pickle), verified against sklearn on every test session.
    npz = OUT / f"{VERSION}.npz"
    export_sklearn_forest(m, npz)
    manifest["runtime_artifact"] = {"file": npz.name, "sha256": hashlib.sha256(npz.read_bytes()).hexdigest(),
                                    "bytes": npz.stat().st_size, "format": "numpy npz, allow_pickle=False"}
    man_path = OUT / f"{VERSION}.manifest.json"
    man_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    rt = IsolationForestRuntime.load(man_path)
    s_rt = rt.score(X[te])
    parity = float(np.abs(s_rt - s_te).max())
    print(f"runtime parity vs sklearn on {int(te.sum())} sessions: max |diff| = {parity:.2e}")
    if parity > 1e-9:
        sys.exit("Runtime scorer does not match sklearn; do not deploy.")
    manifest["runtime_artifact"]["parity_max_abs_diff_vs_sklearn"] = parity
    manifest["runtime_artifact"]["parity_sessions"] = int(te.sum())
    man_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"wrote {art} ({art.stat().st_size} bytes, sha256 {sha[:16]}…)")
    print(f"test-period PR-AUC {met['pr_auc']:.4f}, ROC {met['roc_auc']:.3f}, user PR-AUC {user['pr_auc']:.3f}; "
          f"would-alert {alert_rate_te:.2%}, high {high_rate_te:.2%}; {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
