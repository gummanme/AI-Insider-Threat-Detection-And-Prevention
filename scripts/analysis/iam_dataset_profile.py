"""Profile of the IAM login dataset: hours, devices, sharing, sessions, leavers, insiders vs rest.

Run from the project root after exporting the tables (see docs/IAM_DATASET_ANALYSIS.md):
    python scripts/analysis/iam_dataset_profile.py
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
import json
import numpy as np
import pandas as pd

X = str(ROOT / "datasets" / "iam") + "/"
lh = pd.read_csv(X + "export/login_history.csv", parse_dates=["ts"])
emp = pd.read_csv(X + "export/employees.csv", parse_dates=["termination_date", "first_login_at", "last_login_at"])
ud = pd.read_csv(X + "export/user_devices.csv", parse_dates=["first_seen", "last_seen"])
base = pd.read_csv(X + "export/baselines.csv")
ud["is_primary"] = ud.is_primary.eq("t")
emp["is_privileged"] = emp.is_privileged.eq("t")
ins = pd.read_csv(X + "answers/insiders.csv", dtype=str)
ins = ins[ins.dataset == "4.2"].copy()
ins["start"] = pd.to_datetime(ins.start, format="%m/%d/%Y %H:%M:%S")
ins["end"] = pd.to_datetime(ins.end, format="%m/%d/%Y %H:%M:%S")
ins["scenario"] = ins.scenario.astype(int)

out = {}
pd.set_option("display.width", 200)
def show(title, obj):
    print(f"\n=== {title} ===")
    print(obj if isinstance(obj, str) else obj.to_string())

# ---------------------------------------------------------------- A overview
lo = lh[lh.activity == "Logon"]
lf = lh[lh.activity == "Logoff"]
show("A. overview", pd.Series({
    "events": len(lh), "logons": len(lo), "logoffs": len(lf), "employees": lh.user_id.nunique(), "devices": lh.device_id.nunique(),
    "from": lh.ts.min(), "to": lh.ts.max(), "days": (lh.ts.max() - lh.ts.min()).days,
    "employees_with_no_logins": int((emp.login_count == 0).sum()), "source_values": ",".join(lh.source.unique())}))

# ---------------------------------------------------------------- B when do people log on
lo = lo.assign(hour=lo.ts.dt.hour, dow=lo.ts.dt.dayofweek)
hr = lo.groupby("hour").size()
show("B1. logons by hour (share %)", (hr / hr.sum() * 100).round(1).to_frame("pct").T)
dw = lo.groupby("dow").size()
show("B2. logons by weekday Mon..Sun (share %)", (dw / dw.sum() * 100).round(1).to_frame("pct").T)
wk = lo.set_index("ts").resample("W").size()
show("B3. weekly logons: min/median/max and first/last 3 weeks", pd.concat([wk.describe()[["min", "50%", "max"]], wk.head(3), wk.tail(3)]))
lo["off"] = (lo.hour < 7) | (lo.hour >= 19) | (lo.dow >= 5)
show("B4. off-hours logons (before 07:00, from 19:00, or weekend)", f"{lo.off.mean()*100:.1f}% of all logons ({lo.off.sum():,})")

# ---------------------------------------------------------------- C per employee
per = lo.groupby("user_id").size().rename("logons").to_frame().join(emp.set_index("user_id")[["job_role", "functional_unit", "is_privileged", "employment_status"]])
dev_n = ud.groupby("user_id").size().rename("devices")
per = per.join(dev_n)
per["off_share"] = lo.groupby("user_id").off.mean()
show("C1. logons per employee", per.logons.describe().round(0))
show("C2. devices per employee", per.devices.describe().round(1))
show("C3. by job role (top 12 by headcount): n, median logons, median devices, off-hours %",
     per.groupby("job_role").agg(n=("logons", "size"), med_logons=("logons", "median"), med_devices=("devices", "median"), off_pct=("off_share", lambda s: round(s.mean() * 100, 1)))
     .sort_values("n", ascending=False).head(12))
show("C4. privileged vs others", per.groupby("is_privileged").agg(n=("logons", "size"), med_logons=("logons", "median"), med_devices=("devices", "median"), off_pct=("off_share", lambda s: round(s.mean() * 100, 1))))
show("C5. employees using the most devices (top 8)", per.sort_values("devices", ascending=False).head(8)[["job_role", "logons", "devices", "off_share"]].round(3))

# ---------------------------------------------------------------- D shared devices
users_per_dev = ud.groupby("device_id").size()
show("D1. employees per device", users_per_dev.describe().round(1))
prim = ud[ud.is_primary][["user_id", "device_id"]].rename(columns={"device_id": "primary_dev"})
lo2 = lo.merge(prim, on="user_id", how="left")
lo2["on_primary"] = lo2.device_id == lo2.primary_dev
share_primary = lo2.groupby("user_id").on_primary.mean()
show("D2. share of each employee's logons that happen on their own primary PC", share_primary.describe().round(3))
solo = (ud.groupby("user_id").logon_count.apply(lambda s: s.max() / s.sum()))
show("D3. employees with >=90% of logons on one PC / <50%", f"{(solo >= .9).sum()} / {(solo < .5).sum()} of {len(solo)}")
top_user_dev = ud.sort_values("logon_count", ascending=False).groupby("device_id").head(1).set_index("device_id")
tot_dev = ud.groupby("device_id").logon_count.sum()
dom = (top_user_dev.logon_count / tot_dev).dropna()
show("D4. devices where one employee makes >=90% of logons", f"{(dom >= .9).sum()} of {len(dom)} devices")

# ---------------------------------------------------------------- E sessions
lh2 = lh.sort_values(["user_id", "device_id", "ts"]).reset_index(drop=True)
lh2["next_act"] = lh2.groupby(["user_id", "device_id"]).activity.shift(-1)
lh2["next_ts"] = lh2.groupby(["user_id", "device_id"]).ts.shift(-1)
paired = lh2[(lh2.activity == "Logon") & (lh2.next_act == "Logoff")].copy()
paired["dur_h"] = (paired.next_ts - paired.ts).dt.total_seconds() / 3600
unpaired = (lh2.activity == "Logon") & (lh2.next_act != "Logoff")
show("E1. session length (hours) logon->logoff on same PC", paired.dur_h.describe().round(2))
show("E2. logons without a following logoff", f"{unpaired.sum():,} ({unpaired.sum()/len(lo)*100:.1f}% of logons); sessions > 12h: {(paired.dur_h>12).sum():,}")

# concurrent sessions: a user logged on to 2+ PCs at once
ev = []
for r in paired.itertuples(index=False):
    ev.append((r.user_id, r.ts, 1)); ev.append((r.user_id, r.next_ts, -1))
ev = pd.DataFrame(ev, columns=["user_id", "t", "d"]).sort_values(["user_id", "t", "d"])
ev["open"] = ev.groupby("user_id").d.cumsum()
conc = ev[ev.open >= 2].groupby("user_id").size().rename("overlaps")
show("E3. employees who were logged on to 2+ PCs at the same time", f"{len(conc)} of {lh.user_id.nunique()} employees; total overlap starts: {int(conc.sum()):,}; top: {conc.sort_values(ascending=False).head(5).to_dict()}")

# ---------------------------------------------------------------- F leavers
left = emp[emp.employment_status == "terminated"]
show("F1. employees who left (LDAP)", f"{len(left)} of {len(emp)}; their median logins {left.login_count.median():.0f} vs stayers {emp[emp.employment_status!='terminated'].login_count.median():.0f}")
lastgap = (left.termination_date - left.last_login_at).dt.days
show("F2. days between last login and estimated leaving date", lastgap.describe().round(1))

# ---------------------------------------------------------------- G insiders
rows = []
lo["date"] = lo.ts.dt.normalize()
for r in ins.itertuples(index=False):
    u = lo[lo.user_id == r.user]
    inwin = u[(u.ts >= r.start.normalize()) & (u.ts <= r.end + pd.Timedelta(days=1))]
    outwin = u.drop(inwin.index)
    pu = prim.set_index("user_id").primary_dev.get(r.user)
    rows.append({"user": r.user, "scen": r.scenario, "win_days": max((r.end - r.start).days, 1),
                 "logons_in": len(inwin), "logons_out": len(outwin),
                 "off_in": inwin.off.mean() if len(inwin) else np.nan, "off_out": outwin.off.mean() if len(outwin) else np.nan,
                 "nonprim_in": (inwin.device_id != pu).mean() if len(inwin) else np.nan, "nonprim_out": (outwin.device_id != pu).mean() if len(outwin) else np.nan,
                 "pcs_in": inwin.device_id.nunique(), "role": emp.set_index("user_id").job_role.get(r.user)})
g = pd.DataFrame(rows)
g["rate_in"] = g.logons_in / g.win_days
days_out = (lo.ts.max() - lo.ts.min()).days
g["rate_out"] = g.logons_out / days_out
show("G1. insiders (n=%d): inside their attack window vs the rest of their history" % len(g),
     g.groupby("scen").agg(n=("user", "size"), off_in=("off_in", "mean"), off_out=("off_out", "mean"), nonprim_in=("nonprim_in", "mean"),
                           nonprim_out=("nonprim_out", "mean"), logons_per_day_in=("rate_in", "mean"), logons_per_day_out=("rate_out", "mean")).round(3))
all_off = per.off_share.mean()
rest = per.drop(index=[u for u in ins.user if u in per.index])
show("G2. everyone else: off-hours share / non-primary share / logons per day",
     f"{rest.off_share.mean():.3f} / {(1 - share_primary.drop(index=[u for u in ins.user if u in share_primary.index]).mean()):.3f} / {rest.logons.mean()/days_out:.2f}")

# how well would simple features rank an insider *within their own attack window*? compare to same-length windows of normal users
rng = np.random.default_rng(1)
def window_feats(u, a, b):
    d = lo[(lo.user_id == u) & (lo.ts >= a) & (lo.ts <= b)]
    pu = prim.set_index("user_id").primary_dev.get(u)
    return (len(d) / max((b - a).days, 1), d.off.mean() if len(d) else 0, (d.device_id != pu).mean() if len(d) else 0, d.device_id.nunique())
ins_f = np.array([window_feats(r.user, r.start.normalize(), r.end + pd.Timedelta(days=1)) for r in ins.itertuples(index=False)])
norm_users = rng.choice(rest.index.values, 300, replace=False)
norm_f = []
for u in norm_users:
    r0 = ins.sample(1, random_state=int(rng.integers(1e6))).iloc[0]
    norm_f.append(window_feats(u, r0.start.normalize(), r0.end + pd.Timedelta(days=1)))
norm_f = np.array(norm_f)
def auc(pos, neg):
    s = pd.Series(np.concatenate([pos, neg])).rank().values
    n1, n0 = len(pos), len(neg)
    return (s[:n1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0)
names = ["logons/day", "off-hours share", "non-primary-PC share", "distinct PCs"]
show("G3. AUC of single login features for insiders-in-window vs ordinary employees in similar windows (0.5 = no signal)",
     pd.Series({n: round(auc(ins_f[:, i], norm_f[:, i]), 3) for i, n in enumerate(names)}))
show("G4. per scenario AUC (distinct PCs / off-hours)", pd.DataFrame({
    s: {"distinct PCs": round(auc(ins_f[(ins.scenario == s).values, 3], norm_f[:, 3]), 3), "off-hours": round(auc(ins_f[(ins.scenario == s).values, 1], norm_f[:, 1]), 3),
        "n": int((ins.scenario == s).sum())} for s in (1, 2, 3)}))
print("\nOK")
