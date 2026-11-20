r"""Replay CERT events in time order through the models' scores into the IAM service.

    python scripts/replay_cert_stream.py --api http://localhost:8000 --speed 7200

What is replayed
  * Real CERT events (logon, logoff, USB connect, file access) from datasets/processed/master_timeline.parquet,
    for the insider-scenario users named in the CERT answers file plus some ordinary "noise" users.
  * Each logon goes through POST /iam/auth/login (risk-adaptive), each USB/file event through
    POST /iam/authz/check (RBAC/ABAC + the restrictions the prevention layer has applied so far).
  * When a session ends, the existing fusion models' score for that session
    (final_risk_scores.parquet) becomes an alert via the AlertAdapter -> POST /soc/ingest/alert.
    LOW sessions raise no alert. Nothing is faked: the scores are the trained models' own output.
  * Optional extras (--extras, default on) add the situations CERT cannot contain, because it has no
    network data: impossible travel, a new-country login, cross-department access, a disabled
    endpoint agent and repeated failed access.

Timestamps are shifted by whole weeks, so weekday and time-of-day are preserved but the replay ends
"now". Pacing: --speed N means N simulated seconds per real second.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402
import pandas as pd  # noqa: E402
import pyarrow.parquet as pq  # noqa: E402

from backend.app.infrastructure.iam import geo  # noqa: E402
from backend.app.infrastructure.iam.alert_adapter import MIN_ALERT_RISK, fusion_to_alert, risk_to_100  # noqa: E402
from backend.app.infrastructure.iam.seed import parse_ldap  # noqa: E402

PROC = ROOT / "datasets" / "processed"
WEEK = timedelta(days=7)
SCENARIO_NAMES = {1: "after-hours + USB + upload, then leaves", 2: "job hunting, then USB theft before leaving",
                  3: "disgruntled sysadmin, keylogger, impersonation"}


# ------------------------------------------------------------------ data selection
def load_insiders(answers_dir: Path, release: str = "4.2") -> pd.DataFrame:
    df = pd.read_csv(answers_dir / "insiders.csv", dtype=str)
    df = df[df["dataset"] == release].copy()
    df["start"] = pd.to_datetime(df["start"], format="%m/%d/%Y %H:%M:%S")
    df["end"] = pd.to_datetime(df["end"], format="%m/%d/%Y %H:%M:%S")
    df["scenario"] = df["scenario"].astype(int)
    return df


def read_timeline(users: list[str]) -> pd.DataFrame:
    cols = ["timestamp", "user", "pc", "event_type", "session_id"]
    t = pq.read_table(PROC / "master_timeline.parquet", columns=cols, filters=[("user", "in", users)]).to_pandas()
    return t.sort_values("timestamp").reset_index(drop=True)


@dataclass
class Item:
    t: datetime
    kind: str                       # logon | logoff | usb | file | alert | extra
    user: str
    data: dict = field(default_factory=dict)


def build_stream(args, rng: random.Random) -> tuple[list[Item], dict]:
    insiders = load_insiders(Path(args.answers))
    fusion_cols = ["session_id", "user", "pc", "if_score_norm", "lstm_score_norm", "gnn_score_norm", "cnn_score_norm",
                   "final_risk_score", "risk_category", "if_flag", "lstm_flag", "gnn_flag", "flag_count",
                   "cnn_anomaly_prediction"]
    fusion = pq.read_table(PROC / "final_risk_scores.parquet", columns=fusion_cols,
                           filters=[("user", "in", sorted(insiders["user"]))]).to_pandas()
    tl_ins = read_timeline(sorted(insiders["user"]))

    # pick, per scenario, the insiders the models actually flagged most (so the demo has substance)
    chosen: list[pd.Series] = []
    wanted = [int(s) for s in args.scenarios.split(",")]
    for scen in wanted:
        cand = insiders[insiders["scenario"] == scen]
        scored = []
        for _, r in cand.iterrows():
            ev = tl_ins[(tl_ins["user"] == r["user"]) & (tl_ins["timestamp"] >= r["start"] - timedelta(days=1))
                        & (tl_ins["timestamp"] <= r["end"] + timedelta(days=1))]
            n_flag = int((fusion[fusion["session_id"].isin(ev["session_id"])]["risk_category"] != "LOW").sum())
            scored.append((n_flag, len(ev), r))
        scored.sort(key=lambda x: (-x[0], -x[1]))
        chosen.extend(r for _, n, r in scored[: args.per_scenario] if n)
    if args.users:
        for u in args.users.split(","):
            row = insiders[insiders["user"] == u]
            if not row.empty:
                chosen.append(row.iloc[0])
    if not chosen:
        sys.exit("No insider users found in the answers file for the requested scenarios.")

    # windows (clipped to the last N days of the scenario) and noise users
    windows: dict[str, tuple[datetime, datetime, str]] = {}
    for r in chosen:
        w_end = r["end"] + timedelta(days=1)
        w_start = max(r["start"] - timedelta(days=2), w_end - timedelta(days=args.window_days))
        windows[r["user"]] = (w_start, w_end, f"insider S{r['scenario']}")
    ref_start, ref_end, _ = windows[chosen[0]["user"]]

    noise: list[str] = []
    if args.noise_users:
        everyone = pq.read_table(PROC / "master_timeline.parquet", columns=["user", "timestamp"]).to_pandas()
        active = everyone[(everyone["timestamp"] >= ref_start) & (everyone["timestamp"] <= ref_end)]["user"].unique()
        pool = sorted(set(active) - set(insiders["user"]))
        noise = rng.sample(pool, min(args.noise_users, len(pool)))
        for u in noise:
            windows[u] = (ref_start, ref_end, "ordinary")

    users = list(windows)
    tl = read_timeline(users)
    parts = []
    for u, (a, b, _) in windows.items():
        parts.append(tl[(tl["user"] == u) & (tl["timestamp"] >= a) & (tl["timestamp"] <= b)])
    ev = pd.concat(parts).sort_values("timestamp")

    # whole-week shift per user so every window ends within the last 7 days
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    shift = {u: ((now - timedelta(minutes=5) - w[1]) // WEEK) * WEEK for u, w in windows.items()}

    sess_ids = ev["session_id"].unique().tolist()
    fus = pq.read_table(PROC / "final_risk_scores.parquet", columns=fusion_cols,
                        filters=[("session_id", "in", sess_ids)]).to_pandas().set_index("session_id")
    feats = pq.read_table(PROC / "isolation_forest_features.parquet",
                          filters=[("session_id", "in", sess_ids)]).to_pandas().set_index("session_id")
    shap = pq.read_table(PROC / "shap_explanations.parquet").to_pandas()
    shap = shap[shap["session_id"].isin(sess_ids)]
    shap_by = {k: g.assign(a=g["shap_value"].abs()).sort_values("a", ascending=False).to_dict("records")
               for k, g in shap.groupby("session_id")}

    ldap, _ = parse_ldap(Path(args.cert_root) / "LDAP")
    offices = {u: geo.office_for_unit(ldap[u].functional_unit) if u in ldap else geo.OFFICES["Seattle"] for u in users}

    items: list[Item] = []
    kind_map = {"logon": "logon", "logoff": "logoff", "device_connect": "usb", "file_access": "file"}
    for r in ev.itertuples(index=False):
        k = kind_map.get(r.event_type)
        if k is None:
            continue
        t = r.timestamp.to_pydatetime() + shift[r.user]
        items.append(Item(t, k, r.user, {"pc": r.pc, "session_id": r.session_id, "ip": geo.office_ip(offices[r.user], r.user)}))
    for sid, g in ev.groupby("session_id"):
        if sid not in fus.index:
            continue
        row = fus.loc[sid]
        if risk_to_100(row["final_risk_score"]) < MIN_ALERT_RISK:
            continue
        u = g["user"].iloc[0]
        end = g["timestamp"].max().to_pydatetime() + shift[u] + timedelta(seconds=1)
        row_d = {**row.to_dict(), "session_id": sid, "user": u}
        alert = fusion_to_alert(row_d, feats.loc[sid].to_dict() if sid in feats.index else {}, shap_by.get(sid, []),
                                timestamp=end.isoformat(), location=offices[u].city, source_ip=geo.office_ip(offices[u], u))
        items.append(Item(end, "alert", u, alert))

    meta = {"insiders": [(r["user"], int(r["scenario"])) for r in chosen], "noise": noise, "offices": offices,
            "shift": shift, "windows": windows, "ldap": ldap}
    items.sort(key=lambda i: (i.t, {"logon": 0, "usb": 1, "file": 1, "logoff": 2, "alert": 3}.get(i.kind, 4)))
    if args.max_events and len(items) > args.max_events:
        alerts = [i for i in items if i.kind == "alert"]
        rest = [i for i in items if i.kind != "alert"]
        keep = rest[-(args.max_events - len(alerts)):] if args.max_events > len(alerts) else []
        cut = keep[0].t if keep else items[-1].t
        items = sorted(keep + [a for a in alerts if a.t >= cut], key=lambda i: i.t)
    return items, meta


# ------------------------------------------------------------------------ sending
class Replayer:
    def __init__(self, base: str, key: str, quiet: bool) -> None:
        self.http = httpx.AsyncClient(base_url=base, timeout=30, headers={"X-Service-Key": key})
        self.sessions: dict[str, dict] = {}          # user -> {access_token, session_id}
        self.stats: Counter = Counter()
        self.quiet = quiet

    def log(self, msg: str) -> None:
        print(msg, flush=True)

    async def login(self, user: str, pc: str, ip: str, t: datetime, **extra) -> dict:
        r = await self.http.post("/api/v1/iam/auth/login", json={"user_id": user, "device_id": pc, "ip": ip,
                                                                  "timestamp": t.isoformat(), **extra})
        body = r.json()
        if r.status_code == 403:
            body = body.get("detail", body)
        status = body.get("status", "denied")
        self.stats[f"login.{status}"] += 1
        if status == "mfa_required":
            code = (await self.http.get(f"/api/v1/iam/dev/totp/{user}")).json()["code"]
            r2 = await self.http.post("/api/v1/iam/auth/mfa/verify", json={"login_id": body["login_id"], "code": code})
            body = r2.json()
            self.stats["login.mfa_completed"] += 1
            status = body.get("status", "denied")
        if status == "authenticated":
            self.sessions[user] = body
        elif status in ("pending_approval", "denied"):
            why = "; ".join(x["text"] for x in body.get("reasons", [])) or body.get("message", "")
            self.log(f"  [{t:%m-%d %H:%M}] LOGIN {status.upper():<17} {user} on {pc}: {why}")
        return body

    async def logoff(self, user: str) -> None:
        s = self.sessions.pop(user, None)
        if s:
            await self.http.post("/api/v1/iam/auth/logout", headers={"Authorization": f"Bearer {s['access_token']}"})

    async def authz(self, user: str, action: str, resource: str, t: datetime, pc: str, ip: str, **ctx) -> dict:
        sess = self.sessions.get(user)
        context = {"device_id": pc, "ip": ip, "timestamp": t.isoformat(), **ctx}
        if sess:
            context["session_id"] = sess["session_id"]
        body = (await self.http.post("/api/v1/iam/authz/check", json={
            "user": user, "action": action, "resource": resource, "context": context})).json()
        self.stats[f"authz.{body.get('decision')}"] += 1
        if body.get("decision") != "allow":
            self.log(f"  [{t:%m-%d %H:%M}] AUTHZ {body['decision'].upper():<7} {user} {action} -> {body['reason']}")
        return body

    async def alert(self, payload: dict) -> dict:
        r = await self.http.post("/api/v1/soc/ingest/alert", json=payload)
        if r.status_code != 200:
            self.log(f"  alert rejected {r.status_code}: {r.text[:200]}")
            self.stats["alert.rejected"] += 1
            return {}
        body = r.json()
        self.stats["alert.duplicate" if body["duplicate"] else "alert.ingested"] += 1
        a = body["alert"]
        acts = ", ".join(f"{x['type']}{'*' if x['status'] == 'pending' else ''}" for x in body.get("actions", []))
        pend = any(x["status"] == "pending" for x in body.get("actions", []))
        self.log(f"* ALERT {a['severity'].upper():<8} {a['user']} {a['threat']} (alert {a['score']}, user risk "
                 f"{body.get('user_risk')}, tier {body.get('tier')})" + (f"  -> {acts}" if acts else "")
                 + ("   (* = staged, needs approval)" if pend else ""))
        for x in body.get("actions", []):
            self.stats[f"action.{x['status']}"] += 1
        return body

    async def close(self) -> None:
        await self.http.aclose()


async def run_extras(rp: Replayer, meta: dict, rng: random.Random, args) -> None:
    """Situations CERT cannot contain (it has no IP/location data)."""
    ldap = meta["ldap"]
    skip = {u for u, _ in meta["insiders"]}
    pool = [u for u in meta["noise"] if u not in skip]
    if len(pool) < 5:
        print("(not enough ordinary users for --extras; raise --noise-users to 6 or more)")
        return
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    day = now.replace(hour=10, minute=0, second=0, microsecond=0)
    while day > now or day.weekday() > 4:
        day -= timedelta(days=1)

    async def known_pc(u: str) -> str:
        tl = read_timeline([u])
        return tl[tl["event_type"] == "logon"]["pc"].mode().iloc[0]

    print("\n--- extras: situations CERT has no data for ---")
    u1, u2, u3, u4, u5 = pool[:5]
    # 1. impossible travel: office login, then Lagos 30 minutes later on the same machine
    pc = await known_pc(u1)
    ip = geo.office_ip(meta["offices"][u1], u1)
    await rp.login(u1, pc, ip, day)
    await rp.login(u1, pc, geo.remote_ip("Lagos", u1), day + timedelta(minutes=30))
    # 2. new country, plausible timing: MFA step-up (the script answers the challenge)
    pc = await known_pc(u2)
    await rp.login(u2, pc, geo.remote_ip("Frankfurt", u2), day - timedelta(days=1) + timedelta(hours=1))
    # 3. accessing another department's application: held for analyst approval
    pc = await known_pc(u3)
    other = "finance.payroll" if ldap[u3].functional_unit != "Finance" else "sales.crm"
    await rp.authz(u3, "app.open", other, day, pc, geo.office_ip(meta["offices"][u3], u3))
    # 4. security tool tampering
    pc = await known_pc(u4)
    await rp.authz(u4, "agent.disable", "endpoint.agent", day, pc, geo.office_ip(meta["offices"][u4], u4))
    await rp.alert({"alert_id": f"extra-agent-{u4}", "user": u4, "threat_type": "Disabled endpoint agent",
                    "severity": "medium", "risk_score": 55, "timestamp": day.isoformat(), "device": pc,
                    "indicators": ["EDR agent service stopped by user", "No change ticket for the endpoint"],
                    "model": "replay extra (synthetic)"})
    # 5. repeated failed access to a restricted share
    pc = await known_pc(u5)
    for i in range(5):
        t = day + timedelta(minutes=i * 5)
        await rp.authz(u5, "hr.view_records", "hr.records", t, pc, geo.office_ip(meta["offices"][u5], u5))
        await rp.alert({"alert_id": f"extra-share-{u5}-{i}", "user": u5, "threat_type": "Repeated failed access to restricted share",
                        "severity": "low", "risk_score": 22, "timestamp": t.isoformat(), "device": pc,
                        "indicators": [f"Denied attempt {i + 1} on hr.records"], "model": "replay extra (synthetic)"})


async def amain(args) -> None:
    rng = random.Random(args.seed)
    t0 = time.time()
    items, meta = build_stream(args, rng)
    kinds = Counter(i.kind for i in items)
    print(f"Replay plan: {len(items)} items {dict(kinds)}")
    for u, s in meta["insiders"]:
        print(f"  insider {u}  scenario {s} ({SCENARIO_NAMES[s]})")
    print(f"  ordinary users: {', '.join(meta['noise']) or '-'}")
    if items:
        print(f"  simulated period {items[0].t:%Y-%m-%d %H:%M} -> {items[-1].t:%Y-%m-%d %H:%M} UTC "
              f"(speed {'max' if args.fast else args.speed}x)")
    if args.dry_run:
        return

    key = args.service_key or os.environ.get("SERVICE_API_KEY", "dev-service-key-change-me")
    rp = Replayer(args.api, key, args.quiet)
    try:
        h = await rp.http.get("/health")
        h.raise_for_status()
    except Exception as exc:
        sys.exit(f"Backend not reachable at {args.api}: {exc}")

    prev = items[0].t if items else None
    sent = 0
    for it in items:
        if not args.fast and prev is not None:
            await asyncio.sleep(min(args.max_sleep, max(0.0, (it.t - prev).total_seconds() / args.speed)))
        prev = it.t
        ip = it.data.get("ip", "")
        if args.alerts_only and it.kind != "alert":
            continue
        if it.kind == "logon":
            await rp.login(it.user, it.data["pc"], ip, it.t)
        elif it.kind == "logoff":
            await rp.logoff(it.user)
        elif it.kind == "usb":
            await rp.authz(it.user, "usb.write", "shared.intranet", it.t, it.data["pc"], ip)
        elif it.kind == "file":
            await rp.authz(it.user, "file.download", "shared.intranet", it.t, it.data["pc"], ip)
        elif it.kind == "alert":
            await rp.alert(it.data)
        sent += 1
        if sent % 500 == 0:
            print(f"  ... {sent}/{len(items)} events", flush=True)

    if args.extras and not args.alerts_only:
        await run_extras(rp, meta, rng, args)

    print("\nSummary:")
    for k, v in sorted(rp.stats.items()):
        print(f"  {k:<22} {v}")
    print(f"done in {time.time() - t0:.0f}s. Open {args.api}/soc to watch the dashboard.")
    await rp.close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--service-key", default=None, help="default: $SERVICE_API_KEY")
    ap.add_argument("--cert-root", default=os.environ.get("CERT_HOST_PATH", ""), help="CERT release folder (needs LDAP/)")
    ap.add_argument("--answers", default=str(ROOT / "datasets" / "iam" / "answers"))
    ap.add_argument("--scenarios", default="1,2,3", help="comma list of CERT insider scenarios")
    ap.add_argument("--per-scenario", type=int, default=1, help="insiders per scenario (best-flagged first)")
    ap.add_argument("--users", default="", help="extra insider user ids to include")
    ap.add_argument("--noise-users", type=int, default=8)
    ap.add_argument("--window-days", type=int, default=7, help="replay the last N days of each scenario")
    ap.add_argument("--speed", type=float, default=7200, help="simulated seconds per real second")
    ap.add_argument("--max-sleep", type=float, default=1.0)
    ap.add_argument("--fast", action="store_true", help="no pacing")
    ap.add_argument("--max-events", type=int, default=6000)
    ap.add_argument("--extras", action=argparse.BooleanOptionalAction, default=True)
    ap.add_argument("--alerts-only", action="store_true", help="only post model alerts (no logins/authz traffic)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    if not args.cert_root:
        sys.exit("Pass --cert-root (the CERT release folder containing LDAP/) or set CERT_HOST_PATH.")
    asyncio.run(amain(args))


if __name__ == "__main__":
    main()
