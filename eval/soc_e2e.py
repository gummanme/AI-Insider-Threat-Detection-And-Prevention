"""End-to-end test of the IAM / prevention layer against a running deployment (Docker stack).

Signs an employee in, sends a model alert, and checks that the automatic response really changes access:
session revoked, risky categories denied, MFA required at next login; then a staged suspension confirmed by a lead,
undo restoring access, and the audit chain verifying. Every step is recorded in results/soc_e2e.json.

    python eval/soc_e2e.py --api http://localhost:8000 [--user BWP0202]
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import save_json  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--user", default="BWP0202")   # not one of the portal demo employees
    ap.add_argument("--service-key", default=os.environ.get("SERVICE_API_KEY", "dev-service-key-change-me"))
    a = ap.parse_args()
    c = httpx.Client(base_url=a.api, timeout=30)
    svc = {"X-Service-Key": a.service_key}
    steps: list[dict] = []

    def check(name: str, ok: bool, **detail) -> bool:
        steps.append({"step": name, "passed": bool(ok), **detail})
        print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail if detail else ''}", flush=True)
        return ok

    lead = c.post("/api/v1/soc/auth/demo-login", json={"role": "soc_lead"})
    if lead.status_code != 200:
        sys.exit("SOC demo sign-in is not enabled; set SOC_DEMO_AUTOLOGIN=true for the test deployment.")
    H = {"Authorization": "Bearer " + lead.json()["access_token"]}
    analyst = {"Authorization": "Bearer " + c.post("/api/v1/soc/auth/demo-login", json={"role": "soc_analyst"}).json()["access_token"]}
    audit_start = c.get("/api/v1/soc/audit?limit=1", headers=H).json()
    seq0 = audit_start[0]["seq"] if audit_start else 0

    prof = c.get(f"/api/v1/soc/iam/employees/{a.user}", headers=H).json()
    check("test employee has no restrictions or alerts before the test",
          not prof["authorisation"]["restrictions"] and not prof["alerts"] and prof["authentication"]["account_state"] == "active",
          account_state=prof["authentication"]["account_state"])
    pc = prof["devices"][0]["id"] if prof["devices"] else "PC-0000"
    now = datetime.now(timezone.utc).replace(hour=10, minute=0, second=0, microsecond=0, tzinfo=None)
    while now.weekday() > 4:
        now = now.replace(day=now.day - 1)

    login = c.post("/api/v1/iam/auth/login", headers=svc, json={"user_id": a.user, "device_id": pc, "ip": "", "timestamp": now.isoformat()}).json()
    check("employee signs in", login.get("status") == "authenticated", status=login.get("status"))
    tok = {"Authorization": "Bearer " + login.get("access_token", "")}
    check("session is valid", c.get("/api/v1/iam/auth/me", headers=tok).status_code == 200)

    def authz(action, resource):
        return c.post("/api/v1/iam/authz/check", headers=svc, json={"user": a.user, "action": action, "resource": resource,
                                                                    "context": {"device_id": pc, "session_id": login.get("session_id")}}).json()
    check("before the alert: USB copy allowed", authz("usb.write", "shared.intranet")["allow"])
    check("before the alert: cloud upload allowed", authz("cloud.upload", "shared.intranet")["allow"])

    t = time.time()
    r = c.post("/api/v1/soc/ingest/alert", headers=svc, json={
        "alert_id": f"e2e-{a.user}-{int(t)}", "user": a.user, "threat_type": "Unusual data upload to personal cloud",
        "severity": "high", "risk_score": 90, "device": pc, "indicators": ["end-to-end test"], "model": "soc_e2e"})
    latency = time.time() - t
    body = r.json()
    executed = sorted({x["type"] for x in body.get("actions", []) if x["status"] == "executed"})
    check("alert ingested and handled", r.status_code == 200, tier=body.get("tier"), user_risk=body.get("user_risk"),
          executed=executed, ingest_to_enforcement_ms=round(latency * 1000, 1))
    check("existing session revoked immediately", c.get("/api/v1/iam/auth/me", headers=tok).status_code == 401)
    check("cloud upload now denied", not authz("cloud.upload", "shared.intranet")["allow"])
    check("USB copy now denied", not authz("usb.write", "shared.intranet")["allow"])
    st = c.get(f"/api/v1/soc/iam/employees/{a.user}", headers=H).json()["authentication"]["account_state"]
    check("account requires step-up", st in ("step_up_required", "restricted"), account_state=st)
    again = c.post("/api/v1/iam/auth/login", headers=svc, json={"user_id": a.user, "device_id": pc, "ip": "", "timestamp": now.isoformat()}).json()
    check("next sign-in needs MFA", again.get("status") == "mfa_required", status=again.get("status"))

    crit = c.post("/api/v1/soc/ingest/alert", headers=svc, json={
        "alert_id": f"e2e-crit-{a.user}-{int(t)}", "user": a.user, "threat_type": "Privilege escalation attempt",
        "severity": "critical", "risk_score": 97, "device": pc, "model": "soc_e2e"}).json()
    sus = [x for x in crit.get("actions", []) if x["type"] == "suspend_account"]
    check("critical alert stages a suspension, not executed", bool(sus) and sus[0]["status"] == "pending", status=sus[0]["status"] if sus else None)
    deny_analyst = c.post(f"/api/v1/soc/actions/{sus[0]['id']}/approve", headers=analyst).status_code if sus else None
    check("analyst cannot confirm a suspension", deny_analyst == 403, http=deny_analyst)
    ok_lead = c.post(f"/api/v1/soc/actions/{sus[0]['id']}/approve", headers=H).json() if sus else {}
    check("lead confirms; suspension executed", ok_lead.get("executed") is True)
    blocked = c.post("/api/v1/iam/auth/login", headers=svc, json={"user_id": a.user, "device_id": pc, "ip": "", "timestamp": now.isoformat()})
    check("suspended employee cannot sign in", blocked.status_code == 403)

    log = c.get(f"/api/v1/soc/actions/log?user={a.user}&limit=100", headers=H).json()
    undone = 0
    for act in log:
        if act["status"] == "executed":
            if c.post(f"/api/v1/soc/actions/{act['id']}/undo", headers=H).status_code == 200:
                undone += 1
        elif act["status"] == "pending":
            c.post(f"/api/v1/soc/actions/{act['id']}/reject", headers=H)
    st2 = c.get(f"/api/v1/soc/iam/employees/{a.user}", headers=H).json()
    check("undo restores the account and lifts restrictions",
          st2["authentication"]["account_state"] == "active" and not st2["authorisation"]["restrictions"],
          actions_undone=undone, account_state=st2["authentication"]["account_state"])
    check("cloud upload allowed again after undo", authz("cloud.upload", "shared.intranet")["allow"])

    ver = c.get("/api/v1/soc/audit/verify", headers=H).json()
    entries = [e for e in c.get("/api/v1/soc/audit?limit=1000", headers=H).json() if e["seq"] > seq0]
    by_type: dict[str, int] = {}
    for e in entries:
        by_type[e["event"]] = by_type.get(e["event"], 0) + 1
    check("audit chain verifies", ver["ok"], entries_checked=ver["entries_checked"])
    check("every step left audit entries", len(entries) > 0, new_entries=len(entries), by_event=by_type)

    res = {"api": a.api, "employee": a.user, "run_at": datetime.now(timezone.utc).isoformat(), "steps": steps,
           "passed": sum(s["passed"] for s in steps), "total": len(steps),
           "adapter": "mock (state in the IAM service's PostgreSQL and Redis); no external IdP/EDR"}
    save_json("soc_e2e.json", res)
    print(f"{res['passed']}/{res['total']} checks passed -> results/soc_e2e.json")


if __name__ == "__main__":
    main()
