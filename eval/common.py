"""Shared paths, data loading, splits and metrics for the AI-ITDPS evaluation.

Everything written under results/ is produced by scripts in eval/; the paper's numbers come only from there.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[1]
PROC = ROOT / "datasets" / "processed"
ANS = ROOT / "datasets" / "iam" / "answers"
RES = ROOT / "results"
SCORES = RES / "scores"
for d in (RES, SCORES):
    d.mkdir(parents=True, exist_ok=True)

SEEDS = [0, 1, 2, 3, 4]
# Time-ordered protocol: train on sessions starting before CUTOFF, test on the rest.
CUTOFF = pd.Timestamp(os.environ.get("EVAL_CUTOFF", "2010-11-01"))
USER_TEST_FRACTION = 0.3          # user-disjoint check
KS = [50, 100, 500, 1000]
USER_KS = [10, 25, 50, 100]
PSYCH = ["psych_openness", "psych_conscientiousness", "psych_extraversion", "psych_agreeableness", "psych_neuroticism"]
IF_FEATURES = ["total_events", "login_count", "logout_count", "file_access_count", "usb_connect_count",
               "usb_disconnect_count", "email_sent_count", "after_hours_events", "weekend_events",
               "session_duration_minutes", "unique_pcs", *PSYCH]


def save_json(name: str, obj) -> Path:
    p = RES / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, default=lambda o: o.item() if hasattr(o, "item") else str(o)), encoding="utf-8")
    return p


def load_json(name: str):
    return json.loads((RES / name).read_text(encoding="utf-8"))


def labels() -> pd.DataFrame:
    """Session table with labels (built by eval/labels.py)."""
    return pd.read_parquet(RES / "labels" / "session_labels.parquet")


def timeline(columns: list[str]) -> pd.DataFrame:
    return pq.read_table(PROC / "master_timeline.parquet", columns=columns).to_pandas()


def split(lab: pd.DataFrame, protocol: str, seed: int = 0) -> tuple[np.ndarray, np.ndarray]:
    """Boolean masks (train, test) over the session table.

    time      : train = sessions starting before CUTOFF, test = from CUTOFF on (all users).
    time_user : additionally users are split; a held-out 30% of users (stratified by insider scenario) is only in test.
    """
    tr = (lab["start"] < CUTOFF).to_numpy()
    te = ~tr
    if protocol == "time":
        return tr, te
    if protocol == "time_user":
        held = held_out_users(lab, seed)
        is_held = lab["user"].isin(held).to_numpy()
        return tr & ~is_held, te & is_held
    raise ValueError(protocol)


def held_out_users(lab: pd.DataFrame, seed: int) -> set[str]:
    users = lab.groupby("user")["user_scenario"].first()
    rng = np.random.default_rng(1000 + seed)
    held: set[str] = set()
    for _, grp in users.groupby(users):
        ids = grp.index.to_numpy()
        rng.shuffle(ids)
        held.update(ids[: int(round(len(ids) * USER_TEST_FRACTION))])
    return held


# ------------------------------------------------------------------------------------- metrics
def roc_auc(y: np.ndarray, s: np.ndarray) -> float:
    p = int(y.sum())
    n = len(y) - p
    if p == 0 or n == 0:
        return float("nan")
    r = pd.Series(s).rank(method="average").to_numpy()
    return float((r[y == 1].sum() - p * (p + 1) / 2) / (p * n))


def pr_auc(y: np.ndarray, s: np.ndarray) -> float:
    """Average precision (step-wise PR-AUC). Ties are broken by original order (stable sort)."""
    if y.sum() == 0:
        return float("nan")
    order = np.argsort(-s, kind="mergesort")
    yy = y[order]
    tp = np.cumsum(yy)
    prec = tp / np.arange(1, len(yy) + 1)
    return float((prec * yy).sum() / yy.sum())


def at_k(y: np.ndarray, s: np.ndarray, k: int) -> tuple[float, float]:
    k = min(k, len(y))
    top = np.argsort(-s, kind="mergesort")[:k]
    hits = float(y[top].sum())
    return hits / k, hits / max(float(y.sum()), 1.0)


def session_metrics(y: np.ndarray, s: np.ndarray) -> dict:
    out = {"pr_auc": pr_auc(y, s), "roc_auc": roc_auc(y, s)}
    for k in KS:
        out[f"p@{k}"], out[f"r@{k}"] = at_k(y, s, k)
    return out


def bootstrap_ci(y: np.ndarray, s: np.ndarray, groups: np.ndarray, fn, reps: int = 1000, seed: int = 0) -> tuple[float, float]:
    """95% percentile CI, resampling whole users (sessions of one user are not independent)."""
    rng = np.random.default_rng(seed)
    uniq, inv = np.unique(groups, return_inverse=True)
    idx_by = [np.flatnonzero(inv == g) for g in range(len(uniq))]
    vals = []
    for _ in range(reps):
        pick = rng.integers(0, len(uniq), len(uniq))
        idx = np.concatenate([idx_by[g] for g in pick])
        if y[idx].sum() == 0:
            continue
        vals.append(fn(y[idx], s[idx]))
    lo, hi = np.percentile(vals, [2.5, 97.5])
    return float(lo), float(hi)
