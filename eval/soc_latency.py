"""Repeated end-to-end latency measurement of the IAM / prevention layer against a running deployment.

For N employees with no open alert: sign in, send one high-tier model alert, and measure
  * ingest_ms        : HTTP round trip of POST /soc/ingest/alert (scoring, policy, enforcement, audit, commit)
  * revoke_check_ms  : time from the ingest response until the employee's token is rejected (first check)
  * revoked          : whether the existing session was rejected at the first check
then undo every action so the employee is restored. Separately, N authorisation decisions and N sign-in decisions
are timed. Alerts are paced so the disruptive-action rate limit (10/min) is never hit.

Writes results/soc_latency.json. Numbers are measured on the machine and deployment named in the file; they are
round trips through the local Docker network, not a production deployment.

    python eval/soc_latency.py --api http://localhost:8000 --n 50
"""
from __future__ import annotations

import argparse
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import save_json  # noqa: E402

PRIVILEGED = {"President", "VicePresident", "Director", "ChiefEngineer", "ITAdmin"}


def dist(xs: list[float]) -> dict:
    a = np.asarray(xs, dtype=float)
    return {"n": int(len(a)), "median": float(np.median(a)), "mean": float(a.mean()), "p95": float(np.percentile(a, 95)),
            "min": float(a.min()), "max": float(a.max()), "std": float(statistics.stdev(a)) if len(a) > 1 else 0.0}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--n", type=int, default=50)
    ap.add_argument("--pace", type=float, default=7.0, help="seconds between alerts (rate limit is 10 disruptive actions/min)")
    ap.add_argument("--service-key", default=os.environ.get("SERVICE_API_KEY", ""))
    a = ap.parse_args()
    if not a.service_key:
        sys.exit("set SERVICE_API_KEY (the deployment's service key)")
    c = httpx.Client(base_url=a.api, timeout=30)
    svc = {"X-Service-Key": a.service_key}
    lead = c.post("/api/v1/soc/auth/demo-login", json={"role": "soc_lead"})
    if lead.status_code != 200:
        sys.exit("SOC demo sign-in is not enabled on this deployment.")
    H = {"Authorization": "Bearer " + lead.json()["access_token"]}

    now = datetime.now(timezone.utc).replace(hour=10, minute=0, second=0, microsecond=0, tzinfo=None)
    while now.weekday() > 4:
        now = now.replace(day=now.day - 1)

    # candidates: active, not privileged, no restrictions and no alerts
    cands, off = [], 0
    while len(cands) < a.n and off < 1000:
        page = c.get(f"/api/v1/soc/iam/employees?state=active&sort=id&limit=200&offset={off}", headers=H).json()["items"]
        if not page:
            break
        off += 200
        for e in page:
            if len(cands) >= a.n:
                break
            if e.get("privileged") or e.get("role") in PRIVILEGED:
                continue
            p = c.get(f"/api/v1/soc/iam/employees/{e['id']}", headers=H).json()
            if p["authorisation"]["restrictions"] or p["alerts"] or not p["devices"] or p["authentication"]["account_state"] != "active":
                continue
            cands.append((e["id"], p["devices"][0]["id"]))
    print(f"{len(cands)} employees selected", flush=True)

    runs, login_ms, authz_ms = [], [], []
    for i, (uid, pc) in enumerate(cands):
        t = time.perf_counter()
        lg = c.post("/api/v1/iam/auth/login", headers=svc, json={"user_id": uid, "device_id": pc, "ip": "", "timestamp": now.isoformat()})
        login_ms.append((time.perf_counter() - t) * 1000)
        body = lg.json()
        if body.get("status") != "authenticated":
            runs.append({"user": uid, "skipped": f"login status {body.get('status')}"})
            continue
        tok = {"Authorization": "Bearer " + body["access_token"]}
        t = time.perf_counter()
        az = c.post("/api/v1/iam/authz/check", headers=svc, json={"user": uid, "action": "cloud.upload", "resource": "shared.intranet",
                                                                  "context": {"device_id": pc, "session_id": body.get("session_id")}})
        authz_ms.append((time.perf_counter() - t) * 1000)
        allowed_before = az.json().get("allow")

        t = time.perf_counter()
        r = c.post("/api/v1/soc/ingest/alert", headers=svc, json={
            "alert_id": f"lat-{uid}-{int(time.time() * 1000)}", "user": uid, "threat_type": "Unusual data upload to personal cloud",
            "severity": "high", "risk_score": 90, "device": pc, "indicators": ["latency measurement"], "model": "soc_latency"})
        ingest = (time.perf_counter() - t) * 1000
        t = time.perf_counter()
        me = c.get("/api/v1/iam/auth/me", headers=tok).status_code
        revoke_check = (time.perf_counter() - t) * 1000
        rb = r.json()
        executed = sorted({x["type"] for x in rb.get("actions", []) if x["status"] == "executed"})
        denied_after = not c.post("/api/v1/iam/authz/check", headers=svc, json={
            "user": uid, "action": "cloud.upload", "resource": "shared.intranet", "context": {"device_id": pc}}).json().get("allow")
        runs.append({"user": uid, "http": r.status_code, "tier": rb.get("tier"), "executed": executed, "ingest_ms": ingest,
                     "revoke_check_ms": revoke_check, "revoked": me == 401, "allowed_before": allowed_before, "denied_after": denied_after})
        # restore the employee
        for act in c.get(f"/api/v1/soc/actions/log?user={uid}&limit=100", headers=H).json():
            if act["status"] == "executed":
                c.post(f"/api/v1/soc/actions/{act['id']}/undo", headers=H)
            elif act["status"] == "pending":
                c.post(f"/api/v1/soc/actions/{act['id']}/reject", headers=H)
        print(f"{i + 1:>3}/{len(cands)} {uid} ingest {ingest:.0f} ms revoked={me == 401} executed={executed}", flush=True)
        time.sleep(a.pace)

    ok = [r for r in runs if "skipped" not in r]
    res = {"api": a.api, "run_at": datetime.now(timezone.utc).isoformat(), "machine": platform.platform(),
           "deployment": "docker compose (backend, PostgreSQL, Redis) on the same laptop; mock enforcement adapter",
           "employees": len(cands), "completed": len(ok),
           "revoked_at_first_check": sum(r["revoked"] for r in ok), "denied_after_alert": sum(r["denied_after"] for r in ok),
           "allowed_before_alert": sum(bool(r["allowed_before"]) for r in ok),
           "ingest_ms": dist([r["ingest_ms"] for r in ok]) if ok else None,
           "revoke_check_ms": dist([r["revoke_check_ms"] for r in ok]) if ok else None,
           "login_decision_ms": dist(login_ms) if login_ms else None, "authz_decision_ms": dist(authz_ms) if authz_ms else None,
           "runs": runs}
    save_json("soc_latency.json", res)
    print(f"completed {len(ok)}/{len(cands)}; ingest median {res['ingest_ms']['median']:.1f} ms p95 {res['ingest_ms']['p95']:.1f} ms")


if __name__ == "__main__":
    main()
