"""Insiders in their attack window vs random windows of ordinary employees, each against their own history.

Run from the project root after exporting the tables (see docs/IAM_DATASET_ANALYSIS.md):
    python scripts/analysis/iam_insider_within_person.py
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
import numpy as np
import pandas as pd

X = str(ROOT / "datasets" / "iam") + "/"
lh = pd.read_csv(X + "export/login_history.csv", parse_dates=["ts"])
ud = pd.read_csv(X + "export/user_devices.csv")
ud["is_primary"] = ud.is_primary.eq("t")
emp = pd.read_csv(X + "export/employees.csv")
ins = pd.read_csv(X + "answers/insiders.csv", dtype=str)
ins = ins[ins.dataset == "4.2"].copy()
ins["start"] = pd.to_datetime(ins.start, format="%m/%d/%Y %H:%M:%S")
ins["end"] = pd.to_datetime(ins.end, format="%m/%d/%Y %H:%M:%S")
ins["scenario"] = ins.scenario.astype(int)

lo = lh[lh.activity == "Logon"].copy()
lo["hour"] = lo.ts.dt.hour
lo["off"] = (lo.hour < 7) | (lo.hour >= 19) | (lo.ts.dt.dayofweek >= 5)
lo["day"] = lo.ts.dt.normalize()
prim = ud[ud.is_primary].set_index("user_id").device_id
lo["nonprim"] = lo.device_id != lo.user_id.map(prim)
alld = pd.date_range(lo.day.min(), lo.day.max())
daily = lo.groupby(["user_id", "day"]).size().unstack(fill_value=0).reindex(columns=alld, fill_value=0)
daily_off = lo[lo.off].groupby(["user_id", "day"]).size().unstack(fill_value=0).reindex(index=daily.index, columns=alld, fill_value=0)
daily_np = lo[lo.nonprim].groupby(["user_id", "day"]).size().unstack(fill_value=0).reindex(index=daily.index, columns=alld, fill_value=0)
wd = np.array([d.dayofweek < 5 for d in alld])


def feats(u, a, b, excl=None):
    """Window features vs the same person's own history outside [excl]."""
    cols = (alld >= a) & (alld <= b)
    own = ~((alld >= (excl or (a, b))[0]) & (alld <= (excl or (a, b))[1])) & wd
    n = max(int(cols.sum()), 1)
    d, o, p = daily.loc[u].values, daily_off.loc[u].values, daily_np.loc[u].values
    base_rate = d[own].mean() + 1e-6
    base_off = o[own].sum() / max(d[own].sum(), 1)
    base_np = p[own].sum() / max(d[own].sum(), 1)
    w_logons = d[cols].sum()
    return {"rate_ratio": (w_logons / n) / base_rate,
            "off_delta": o[cols].sum() / max(w_logons, 1) - base_off,
            "np_delta": p[cols].sum() / max(w_logons, 1) - base_np,
            "max_day_z": (d[cols].max() - d[own].mean()) / (d[own].std() + 1e-6)}


rows = []
for r in ins.itertuples(index=False):
    a, b = r.start.normalize(), (r.end + pd.Timedelta(days=1)).normalize()
    rows.append({"user": r.user, "scenario": r.scenario, **feats(r.user, a, b)})
G = pd.DataFrame(rows)

rng = np.random.default_rng(3)
normal_users = [u for u in daily.index if u not in set(ins.user)]
N = []
for _ in range(600):
    u = normal_users[rng.integers(len(normal_users))]
    r0 = ins.iloc[rng.integers(len(ins))]
    length = (r0.end - r0.start).days + 1
    s = alld[rng.integers(0, len(alld) - length)]
    N.append(feats(u, s, s + pd.Timedelta(days=length)))
N = pd.DataFrame(N)


def auc(pos, neg):
    s = pd.Series(np.concatenate([pos, neg])).rank().values
    n1, n0 = len(pos), len(neg)
    return (s[:n1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0)


print("within-person features: insiders in their attack window vs random windows of ordinary employees (compared to each person's own history)")
res = {}
for f in ["rate_ratio", "off_delta", "np_delta", "max_day_z"]:
    res[f] = {"all": round(auc(G[f], N[f]), 3), **{f"S{s}": round(auc(G[G.scenario == s][f], N[f]), 3) for s in (1, 2, 3)}}
print(pd.DataFrame(res).T.to_string())
print("\nmedian feature values  (insiders by scenario | ordinary windows)")
med = G.groupby("scenario")[["rate_ratio", "off_delta", "np_delta", "max_day_z"]].median().round(2)
med.loc["ordinary"] = N[["rate_ratio", "off_delta", "np_delta", "max_day_z"]].median().round(2)
print(med.to_string())
print("\nshare of insiders / ordinary windows with logons/day >= 2x own normal: ",
      f"{(G.rate_ratio>=2).mean():.2f} / {(N.rate_ratio>=2).mean():.2f};  off-hours share +20pts: {(G.off_delta>=.2).mean():.2f} / {(N.off_delta>=.2).mean():.2f}")
for s in (1, 2, 3):
    g = G[G.scenario == s]
    print(f"scenario {s}: n={len(g)}  rate>=2x: {(g.rate_ratio>=2).mean():.2f}  off-hours +20pts: {(g.off_delta>=.2).mean():.2f}  any of the two: {((g.rate_ratio>=2)|(g.off_delta>=.2)).mean():.2f}")
print(f"ordinary windows flagged by either: {((N.rate_ratio>=2)|(N.off_delta>=.2)).mean():.2f}")
