"""Phase B, step B4b: post the test-period CERT sessions through the live shadow-scoring API.

    .venv-eval/Scripts/python scripts/shadow_replay.py [--api http://localhost:8000] [--batch 2000] [--limit N]

* Sessions: every session that starts on or after the evaluation cutoff (2010-11-01), i.e. data the deployed model
  never saw, in time order, as a live pipeline would post them when each session ends.
* Features come from datasets/processed/isolation_forest_features.parquet, start/end times from the session table.
  No label is sent: labels are used only later by scripts/shadow_validate.py.
* Source tag 'cert_replay'. Shadow mode: the API records scores and would-be decisions only; it creates no alert,
  changes no risk and executes no action. Re-running is safe (rows are unique per session and model version).
The service key is read from .env (SERVICE_API_KEY) and never printed.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

import httpx
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))
from common import CUTOFF, PROC, RES  # noqa: E402


def service_key() -> str:
    env = dict(re.findall(r"^([A-Z_]+)=(.*)$", (ROOT / ".env").read_text(encoding="utf-8"), re.M))
    key = env.get("SERVICE_API_KEY", "").strip()
    if not key:
        sys.exit("SERVICE_API_KEY not set in .env")
    return key


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--batch", type=int, default=2000)
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()

    c = httpx.Client(base_url=a.api, timeout=120, headers={"X-Service-Key": service_key()})
    lab = pd.read_parquet(RES / "labels" / "session_labels.parquet", columns=["session_id", "user", "pc", "start", "end"])
    lab = lab[lab["start"] >= CUTOFF].sort_values(["end", "session_id"])
    feats_cols = None
    probe = c.post("/api/v1/detection/shadow/score", json={"source": "cert_replay", "sessions": []})
    if probe.status_code != 200:
        sys.exit(f"shadow API not available: {probe.status_code} {probe.text[:200]}")
    info = probe.json()
    version = info["model_version"]
    feats = pd.read_parquet(PROC / "isolation_forest_features.parquet")
    feats_cols = [c_ for c_ in feats.columns if c_ not in ("session_id", "user", "pc") and not c_.startswith("psych_")]
    df = lab.merge(feats[["session_id", *feats_cols]], on="session_id", how="inner")
    if a.limit:
        df = df.head(a.limit)
    print(f"model {version}: posting {len(df)} test-period sessions (start >= {CUTOFF.date()}) in batches of {a.batch}")

    tot = {"received": 0, "stored": 0, "duplicates": 0, "would_alert": 0, "score_ms": 0.0, "http_ms": 0.0, "batches": 0}
    t0 = time.time()
    for i in range(0, len(df), a.batch):
        part = df.iloc[i:i + a.batch]
        sessions = [{"session_id": r.session_id, "user": r.user, "pc": r.pc, "start": r.start.isoformat(),
                     "end": r.end.isoformat(), "features": {f: float(getattr(r, f)) for f in feats_cols}}
                    for r in part.itertuples(index=False)]
        t = time.perf_counter()
        resp = c.post("/api/v1/detection/shadow/score", json={"source": "cert_replay", "sessions": sessions})
        ms = (time.perf_counter() - t) * 1000
        if resp.status_code != 200:
            sys.exit(f"batch {i}: HTTP {resp.status_code} {resp.text[:300]}")
        b = resp.json()
        for k in ("received", "stored", "duplicates", "would_alert", "score_ms"):
            tot[k] += b[k]
        tot["http_ms"] += ms
        tot["batches"] += 1
        if tot["batches"] % 10 == 0:
            print(f"  {tot['received']}/{len(df)} sessions, would-alert so far {tot['would_alert']}", flush=True)
    tot["wall_seconds"] = round(time.time() - t0, 1)
    tot["model_version"] = version
    tot["sessions_per_second"] = round(tot["received"] / max(tot["wall_seconds"], 1e-9), 1)
    out = RES / "phase_b" / "shadow_replay_run.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(tot, indent=2), encoding="utf-8")
    print(json.dumps(tot, indent=2))


if __name__ == "__main__":
    main()
