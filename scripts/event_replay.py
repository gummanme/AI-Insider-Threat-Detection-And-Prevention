"""Phase C, live validation: stream the raw test-period CERT activity events through POST /api/v1/detection/events.

    .venv-eval/Scripts/python scripts/event_replay.py [--from 2010-11-01] [--to 2011-06-01] [--batch 20000]

Raw events (logon, logoff, USB, file, e-mail) from datasets/processed/master_timeline.parquet are sent in time order,
as an activity collector would. The backend builds sessions online, computes the features and scores each session
with the deployed model when it closes, in SHADOW mode (source 'event_replay'). At the end the still-open sessions are
flushed. No labels and no precomputed features or scores are sent. Writes results/phase_c/event_replay_run.json.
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
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parent.parent


def service_key() -> str:
    env = dict(re.findall(r"^([A-Z_]+)=(.*)$", (ROOT / ".env").read_text(encoding="utf-8"), re.M))
    return env["SERVICE_API_KEY"].strip()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--from", dest="start", default="2010-11-01")
    ap.add_argument("--to", dest="end", default="2011-06-01")
    ap.add_argument("--batch", type=int, default=20000)
    a = ap.parse_args()
    w0, w1 = pd.Timestamp(a.start), pd.Timestamp(a.end)
    c = httpx.Client(base_url=a.api, timeout=300, headers={"X-Service-Key": service_key()})
    open_before = c.post("/api/v1/detection/events", json={"source": "event_replay", "events": []})
    if open_before.status_code != 200:
        sys.exit(f"events API not available: {open_before.status_code} {open_before.text[:200]}")

    t = pq.read_table(ROOT / "datasets" / "processed" / "master_timeline.parquet",
                      columns=["timestamp", "user", "pc", "event_type"],
                      filters=[("timestamp", ">=", w0), ("timestamp", "<", w1)]).to_pandas()
    t = t.sort_values("timestamp", kind="mergesort").reset_index(drop=True)
    print(f"streaming {len(t)} raw events {w0.date()} .. {w1.date()} in batches of {a.batch}")
    tot = {"events": 0, "ignored_type": 0, "outside_session": 0, "sessions_closed": 0, "stored": 0,
           "would_alert": 0, "requests": 0, "http_ms": 0.0, "max_request_ms": 0.0}
    t0 = time.time()
    i = 0
    while i < len(t):
        j = min(i + a.batch, len(t))
        # never split a group of identical timestamps across two deliveries (the builder orders ties per delivery)
        while j < len(t) and t["timestamp"].iat[j] == t["timestamp"].iat[j - 1]:
            j += 1
        part = t.iloc[i:j]
        events = [{"user": u, "pc": p, "ts": ts.isoformat(), "type": e}
                  for ts, u, p, e in zip(part["timestamp"], part["user"], part["pc"], part["event_type"])]
        s = time.perf_counter()
        r = c.post("/api/v1/detection/events", json={"source": "event_replay", "events": events})
        ms = (time.perf_counter() - s) * 1000
        if r.status_code != 200:
            sys.exit(f"events {i}: HTTP {r.status_code} {r.text[:300]}")
        b = r.json()
        tot["events"] += b["received"]
        for k in ("ignored_type", "outside_session", "sessions_closed", "stored", "would_alert"):
            tot[k] += b[k]
        tot["requests"] += 1
        tot["http_ms"] += ms
        tot["max_request_ms"] = max(tot["max_request_ms"], ms)
        if tot["requests"] % 10 == 0:
            print(f"  {tot['events']}/{len(t)} events, {tot['sessions_closed']} sessions closed", flush=True)
        i = j
    f = c.post("/api/v1/detection/sessions/flush", json={"source": "event_replay"}).json()
    tot["flushed_sessions"] = f["sessions_closed"]
    tot["stored"] += f["stored"]
    tot["would_alert"] += f["would_alert"]
    tot["wall_seconds"] = round(time.time() - t0, 1)
    tot["events_per_second"] = round(tot["events"] / max(tot["wall_seconds"], 1e-9), 1)
    tot["window"] = [str(w0), str(w1)]
    out = ROOT / "results" / "phase_c" / "event_replay_run.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(tot, indent=2), encoding="utf-8")
    print(json.dumps(tot, indent=2))


if __name__ == "__main__":
    main()
