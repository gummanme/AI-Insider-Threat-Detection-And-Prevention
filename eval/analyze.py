"""Phase 2 analysis: metrics, confidence intervals, baselines, fusion variants, ablations, delay and runtime.

Reads results/scores/**, writes results/metrics/*.json and *.csv. No number is typed by hand.

    python eval/analyze.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import KS, RES, SCORES, SEEDS, USER_KS, at_k, bootstrap_ci, labels, pr_auc, roc_auc, save_json, session_metrics  # noqa: E402

OUT = RES / "metrics"
OUT.mkdir(parents=True, exist_ok=True)
BOOT_PER_SEED = 200
BUDGET = 1000                     # alert budget used for delay, per-scenario recall and grouping
WEIGHTS = {"if": 0.33, "lstm": 0.33, "gnn": 0.34}
NAMES = {"if": "Isolation Forest", "lstm": "LSTM-AE", "gnn": "GNN (GraphSAGE)", "cnn": "CNN-AE", "lof": "LOF",
         "ocsvm": "One-Class SVM", "dae": "Dense AE", "if_nopsych": "Isolation Forest (no psychometrics)",
         "gnn_nopsych": "GNN (no psychometrics)"}


def load(protocol: str, model: str, seed: int) -> tuple[pd.DataFrame, dict] | None:
    p = SCORES / protocol / model / f"seed{seed}.parquet"
    if not p.exists():
        return None
    return pd.read_parquet(p), json.loads(p.with_suffix(".json").read_text(encoding="utf-8"))


def minmax(s: np.ndarray, meta: dict) -> np.ndarray:
    """The system's normalisation (min-max), with min/max taken from the training scores, clipped to [0, 1]."""
    return np.clip((s - meta["train_min"]) / (meta["train_max"] - meta["train_min"] + 1e-9), 0, 1)


def pct(s: np.ndarray, meta: dict) -> np.ndarray:
    """Percentile of each score within the training-score distribution (for rank fusion)."""
    q = np.asarray(meta["train_quantiles"])
    return np.interp(s, q, np.linspace(0, 1, len(q)))


def frame(protocol: str, seed: int, lab: pd.DataFrame) -> pd.DataFrame | None:
    """Test sessions of one protocol/seed with every model's score and flag, plus the fusion variants."""
    base = None
    metas = {}
    for m in NAMES:
        got = load(protocol, m, seed)
        if got is None:
            continue
        df, meta = got
        metas[m] = meta
        df = df.rename(columns={"score": m, "flag": f"{m}_flag", "available": f"{m}_available"})
        base = df if base is None else base.merge(df, on="session_id", how="inner")
    if base is None or not all(m in metas for m in ("if", "lstm", "gnn")):
        return None
    f = base.merge(lab, on="session_id", how="left")

    def fuse(parts: dict[str, float], src: dict[str, str]) -> np.ndarray:
        tot = sum(parts.values())
        return sum(w / tot * minmax(f[src[k]].to_numpy(), metas[src[k]]) for k, w in parts.items())

    src = {"if": "if", "lstm": "lstm", "gnn": "gnn"}
    f["fusion"] = fuse(WEIGHTS, src)
    f["fusion_no_gnn"] = fuse({"if": .33, "lstm": .33}, src)
    f["fusion_no_lstm"] = fuse({"if": .33, "gnn": .34}, src)
    f["fusion_no_if"] = fuse({"lstm": .33, "gnn": .34}, src)
    if "if_nopsych" in metas and "gnn_nopsych" in metas:
        f["fusion_nopsych"] = fuse(WEIGHTS, {"if": "if_nopsych", "lstm": "lstm", "gnn": "gnn_nopsych"})
    ranks = np.mean([pct(f[m].to_numpy(), metas[m]) for m in ("if", "lstm", "gnn")], axis=0)
    f["rank_fusion"] = ranks
    votes = f[["if_flag", "lstm_flag", "gnn_flag"]].sum(axis=1).to_numpy()
    f["vote_fusion"] = votes + 1e-3 * ranks          # majority vote, ties broken by rank fusion
    f["vote_flag"] = (votes >= 2).astype(int)
    f["fusion_high"] = (f["fusion"] >= 0.50).astype(int)      # High or Critical band (thresholds 0.50 / 0.75)
    f["random"] = np.random.default_rng(10_000 + seed).random(len(f))   # chance reference for every metric
    f.attrs["metas"] = metas
    return f


METHODS = ["random", "if", "lstm", "gnn", "cnn", "lof", "ocsvm", "dae", "fusion", "rank_fusion", "vote_fusion",
           "fusion_no_gnn", "fusion_no_lstm", "fusion_no_if", "if_nopsych", "gnn_nopsych", "fusion_nopsych"]
LABELS = {**NAMES, "random": "Random ranking", "fusion": "Weighted fusion (system)", "rank_fusion": "Mean-rank fusion", "vote_fusion": "Majority vote",
          "fusion_no_gnn": "Fusion without GNN", "fusion_no_lstm": "Fusion without LSTM", "fusion_no_if": "Fusion without IF",
          "fusion_nopsych": "Fusion without psychometrics"}


def summarise(vals: list[dict]) -> dict:
    keys = vals[0].keys()
    return {k: {"mean": float(np.nanmean([v[k] for v in vals])), "std": float(np.nanstd([v[k] for v in vals], ddof=1)) if len(vals) > 1 else 0.0}
            for k in keys}


def user_metrics(f: pd.DataFrame, col: str) -> dict:
    u = f.groupby("user").agg(score=(col, "max"), y=("y", "max"))
    y, s = u["y"].to_numpy(), u["score"].to_numpy()
    out = {"pr_auc": pr_auc(y, s), "roc_auc": roc_auc(y, s), "n_users": int(len(u)), "n_pos": int(y.sum())}
    for k in USER_KS:
        out[f"p@{k}"], out[f"r@{k}"] = at_k(y, s, k)
    return out


GNN_BASED = {"gnn", "gnn_nopsych", "fusion", "fusion_no_lstm", "fusion_no_if", "fusion_nopsych", "rank_fusion", "vote_fusion"}


def alert_time(f: pd.DataFrame, col: str) -> pd.Series:
    """When a session's score exists: its start, or the end of its week for scores that use the weekly GNN."""
    if col in GNN_BASED:
        av = f["gnn_nopsych_available" if col in ("gnn_nopsych", "fusion_nopsych") else "gnn_available"]
        return pd.concat([f["start"], av], axis=1).max(axis=1)
    return f["start"]


def delay(f: pd.DataFrame, col: str, budget: int = BUDGET) -> dict:
    """Days from an insider's first malicious event (in the test period) to the first moment one of their sessions
    (from that day on) is inside the alert budget, using the time at which the score is available."""
    top = set(f.nlargest(budget, col)["session_id"])
    at = alert_time(f, col)
    res = []
    for insider, g in f[f["y"] == 1].groupby("mal_insider"):
        t0 = g["first_mal_ts"].min()
        acc = g["user"].iloc[0]
        sel = (f["session_id"].isin(top)) & (f["user"].isin({acc, insider})) & (f["start"] >= t0.normalize())
        res.append({"insider": insider, "detected": bool(sel.any()),
                    "delay_days": float(max((at[sel].min() - t0).total_seconds(), 0) / 86400) if sel.any() else None})
    det = [r["delay_days"] for r in res if r["detected"]]
    return {"insiders": len(res), "detected": len(det), "median_delay_days": float(np.median(det)) if det else None,
            "per_insider": res}


def per_scenario(f: pd.DataFrame, col: str, budget: int = BUDGET) -> dict:
    top = set(f.nlargest(budget, col)["session_id"])
    out = {}
    for sc in (1, 2, 3):
        pos = f[f["mal_scenario"] == sc]
        out[sc] = {"malicious_sessions": int(len(pos)), "recall_at_budget": float(pos["session_id"].isin(top).mean()) if len(pos) else None,
                   "insiders": int(pos["mal_insider"].nunique()),
                   "insiders_hit": int(pos.loc[pos["session_id"].isin(top), "mal_insider"].nunique())}
    return out


def flag_metrics(f: pd.DataFrame) -> dict:
    y = f["y"].to_numpy()
    out = {}
    for name, col in [("IF flag", "if_flag"), ("LSTM-AE flag", "lstm_flag"), ("GNN flag", "gnn_flag"), ("CNN-AE flag", "cnn_flag"),
                      ("Majority vote (>=2 of IF/LSTM/GNN)", "vote_flag"), ("Fusion High or Critical", "fusion_high")]:
        if col not in f:
            continue
        p_ = f[col].to_numpy()
        tp = int(((p_ == 1) & (y == 1)).sum())
        fp = int(((p_ == 1) & (y == 0)).sum())
        fn = int(((p_ == 0) & (y == 1)).sum())
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        out[name] = {"flagged": int(p_.sum()), "tp": tp, "precision": prec, "recall": rec, "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0}
    return out


def grouping(f: pd.DataFrame, col: str, budget: int = BUDGET) -> dict:
    top = f.nlargest(budget, col)
    days = top.assign(day=top["start"].dt.normalize())
    ins_hit = set(top.loc[top["y"] == 1, "mal_insider"])
    return {"session_alerts": int(len(top)), "user_alerts": int(top["user"].nunique()),
            "user_day_alerts": int(days.groupby(["user", "day"]).ngroups),
            "malicious_sessions_in_alerts": int(top["y"].sum()), "insiders_hit": len(ins_hit),
            "top_users": top["user"].value_counts().head(5).to_dict()}


def weight_grid(fs: list[pd.DataFrame]) -> list[dict]:
    rows = []
    for wi in np.round(np.arange(0, 1.0001, 0.1), 2):
        for wl in np.round(np.arange(0, 1.0001 - wi, 0.1), 2):
            wg = round(1 - wi - wl, 2)
            vals = []
            for f in fs:
                m = f.attrs["metas"]
                s = wi * minmax(f["if"].to_numpy(), m["if"]) + wl * minmax(f["lstm"].to_numpy(), m["lstm"]) + wg * minmax(f["gnn"].to_numpy(), m["gnn"])
                vals.append(pr_auc(f["y"].to_numpy(), s))
            rows.append({"w_if": float(wi), "w_lstm": float(wl), "w_gnn": wg, "pr_auc_mean": float(np.mean(vals)), "pr_auc_std": float(np.std(vals, ddof=1))})
    return rows


def runtime() -> list[dict]:
    rows = []
    for p in sorted(SCORES.glob("*/*/seed*.json")):
        m = json.loads(p.read_text(encoding="utf-8"))
        rows.append({"protocol": m["protocol"], "model": m["model"], "seed": m["seed"], "fit_seconds": m["fit_seconds"],
                     "score_seconds": m["score_seconds"], "n_train": m["n_train_sessions"], "n_test": m["n_test_sessions"]})
    df = pd.DataFrame(rows)
    if df.empty:
        return []
    return df.groupby(["protocol", "model"]).agg(fit_mean=("fit_seconds", "mean"), fit_std=("fit_seconds", "std"),
                                                 score_mean=("score_seconds", "mean"), n_train=("n_train", "first"),
                                                 n_test=("n_test", "first")).reset_index().to_dict(orient="records")


def main() -> None:
    lab = labels()[["session_id", "user", "start", "y", "mal_scenario", "mal_insider", "first_mal_ts", "y_user"]]
    report = {"budget": BUDGET, "bootstrap": f"{BOOT_PER_SEED} user-level resamples per seed, pooled over seeds", "protocols": {}}
    for protocol in ("time", "time_user"):
        fs = [x for x in (frame(protocol, s, lab) for s in SEEDS) if x is not None]
        if not fs:
            continue
        pr: dict = {"seeds": len(fs), "test_sessions": int(np.mean([len(f) for f in fs])),
                    "test_malicious": int(np.mean([f["y"].sum() for f in fs])), "methods": {}}
        for m in METHODS:
            if not all(m in f for f in fs):
                continue
            sess = [session_metrics(f["y"].to_numpy(), f[m].to_numpy()) for f in fs]
            boots_pr, boots_roc = [], []
            for i, f in enumerate(fs):
                y, s, g = f["y"].to_numpy(), f[m].to_numpy(), f["user"].to_numpy()
                lo_hi = []
                rng = np.random.default_rng(i)
                uniq, inv = np.unique(g, return_inverse=True)
                idx_by = [np.flatnonzero(inv == k) for k in range(len(uniq))]
                for _ in range(BOOT_PER_SEED):
                    pick = rng.integers(0, len(uniq), len(uniq))
                    idx = np.concatenate([idx_by[k] for k in pick])
                    if y[idx].sum():
                        boots_pr.append(pr_auc(y[idx], s[idx]))
                        boots_roc.append(roc_auc(y[idx], s[idx]))
            ci = {"pr_auc": [float(x) for x in np.percentile(boots_pr, [2.5, 97.5])],
                  "roc_auc": [float(x) for x in np.percentile(boots_roc, [2.5, 97.5])]}
            pr["methods"][m] = {"label": LABELS[m], "session": summarise(sess), "ci95": ci,
                                "user": summarise([user_metrics(f, m) for f in fs]),
                                "scenario": per_scenario(fs[0], m), "delay": delay(fs[0], m)}
            print(f"[{protocol}] {LABELS[m]:<34} PR-AUC {pr['methods'][m]['session']['pr_auc']['mean']:.4f} "
                  f"ROC {pr['methods'][m]['session']['roc_auc']['mean']:.3f}", flush=True)
        # chance level of the delay/insider-detection metric: 200 independent random rankings of seed 0's test set
        f0 = fs[0].copy()
        rng = np.random.default_rng(20_000)
        det = []
        for _ in range(200):
            f0["_r"] = rng.random(len(f0))
            det.append(delay(f0, "_r")["detected"])
        pr["random_insiders_detected"] = {"mean": float(np.mean(det)), "p95": float(np.percentile(det, 95)), "draws": 200}
        pr["flags"] = [flag_metrics(f) for f in fs]
        pr["grouping"] = {m: grouping(fs[0], m) for m in ("fusion", "if", "cnn") if m in fs[0]}
        if protocol == "time":
            pr["weight_grid"] = weight_grid(fs)
        pr["prevalence"] = float(np.mean([f["y"].mean() for f in fs]))
        report["protocols"][protocol] = pr
    report["runtime"] = runtime()
    save_json("metrics/phase2.json", report)
    print("wrote results/metrics/phase2.json")


if __name__ == "__main__":
    main()
