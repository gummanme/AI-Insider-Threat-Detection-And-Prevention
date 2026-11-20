"""Phase 2: train every detector on the training split and score the test split, for each protocol and seed.

Writes results/scores/<protocol>/<model>/seed<k>.parquet (session_id, score, flag) and a .json with the training-score
statistics and timings. Existing outputs are skipped, so the script can be resumed.

    python eval/run_experiments.py [--protocols time time_user] [--models if lstm ...] [--seeds 0 1 2 3 4]
"""
from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import detectors as D  # noqa: E402
from common import IF_FEATURES, PROC, PSYCH, RES, SCORES, SEEDS, labels, save_json, split, timeline  # noqa: E402

CORE = ["if", "lstm", "gnn", "cnn"]
BASELINES = ["lof", "ocsvm", "dae"]
ABLATION = ["if_nopsych", "gnn_nopsych"]
PLAN = {"time": CORE + BASELINES + ABLATION, "time_user": CORE + BASELINES}


def hardware() -> dict:
    import torch
    def ps(cmd):
        try:
            return subprocess.run(["powershell", "-NoProfile", "-c", cmd], capture_output=True, text=True, timeout=30).stdout.strip()
        except Exception:
            return ""
    return {"cpu": ps("(Get-CimInstance Win32_Processor).Name"), "logical_cpus": ps("(Get-CimInstance Win32_Processor).NumberOfLogicalProcessors"),
            "ram_gb": ps("[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,1)"),
            "gpu": torch.cuda.get_device_name(0) if torch.cuda.is_available() else None, "torch": torch.__version__,
            "cuda": torch.version.cuda, "python": platform.python_version(), "os": platform.platform()}


class Data:
    def __init__(self) -> None:
        t = time.time()
        self.lab = labels().reset_index(drop=True)
        feats = pd.read_parquet(PROC / "isolation_forest_features.parquet")
        self.X = self.lab[["session_id"]].merge(feats, on="session_id", how="left")[IF_FEATURES].to_numpy(dtype=np.float64)
        assert not np.isnan(self.X).any(), "every session must have features"
        self.psych = feats.groupby("user")[PSYCH].first()
        print(f"loaded labels + features in {time.time() - t:.0f}s", flush=True)
        self._records = None
        self._tl = None

    @property
    def records(self):
        if self._records is None:
            import run_lstm as L
            t = time.time()
            seq = pd.read_parquet(PROC / "lstm_sequences.parquet")
            seq = self.lab[["session_id"]].merge(seq, on="session_id", how="left")
            assert seq["seq_length"].notna().all()
            self._records = L.build_dataset(seq, L.MAX_SEQ_LEN)
            print(f"built {len(self._records):,} sequences in {time.time() - t:.0f}s", flush=True)
        return self._records

    @property
    def tl(self):
        if self._tl is None:
            t = time.time()
            self._tl = timeline(["event_id", "session_id", "user", "pc", "timestamp", "event_type", "is_after_hours", "is_weekend"])
            print(f"loaded {len(self._tl):,} timeline events in {time.time() - t:.0f}s", flush=True)
        return self._tl


def run_one(data: Data, protocol: str, model: str, seed: int) -> None:
    out = SCORES / protocol / model / f"seed{seed}.parquet"
    if out.exists():
        return
    out.parent.mkdir(parents=True, exist_ok=True)
    tr, te = split(data.lab, protocol, seed)
    lab_te = data.lab.loc[te]
    t0 = time.time()
    if model in ("if", "if_nopsych", "lof", "ocsvm", "dae"):
        cols = [i for i, c in enumerate(IF_FEATURES) if not (model == "if_nopsych" and c in PSYCH)]
        fn = {"if": D.isolation_forest, "if_nopsych": D.isolation_forest, "lof": D.lof, "ocsvm": D.ocsvm, "dae": D.dense_ae}[model]
        r = fn(data.X[tr][:, cols], data.X[te][:, cols], seed)
        scores, flags, meta = r.test_scores, r.test_flags, r.meta()
    elif model in ("lstm", "cnn"):
        rec = data.records
        rtr = [rec[i] for i in np.flatnonzero(tr)]
        rte = [rec[i] for i in np.flatnonzero(te)]
        r = (D.lstm_ae if model == "lstm" else D.cnn_ae)(rtr, rte, seed)
        scores, flags, meta = r.test_scores, r.test_flags, r.meta()
    elif model in ("gnn", "gnn_nopsych"):
        tl = data.tl
        from common import CUTOFF, held_out_users
        in_train_time = (tl["timestamp"] < CUTOFF).to_numpy()
        if protocol == "time_user":
            held = held_out_users(data.lab, seed)
            tl_tr = tl[in_train_time & ~tl["user"].isin(held).to_numpy()]
        else:
            tl_tr = tl[in_train_time]
        tl_te = tl[~in_train_time]          # test graphs keep every user (PC context); only test sessions are scored
        feats = [f for f in D.NODE_FEATURES if not (model == "gnn_nopsych" and f in PSYCH)]
        r = D.gnn_weekly(tl_tr, tl_te, data.psych, seed, CUTOFF, feats)
        te_tab = r.extra.pop("test_table").set_index(["user", "week"])
        tr_tab = r.extra.pop("train_table").set_index(["user", "week"])
        thr = r.threshold
        wk_te = D.week_index(lab_te["start"], CUTOFF)
        key = pd.MultiIndex.from_arrays([lab_te["user"].to_numpy(), wk_te])
        scores = te_tab["score"].reindex(key).to_numpy(dtype=float)
        n_missing = int(np.isnan(scores).sum())
        # a session whose user has no event in the session's start week (week-boundary edge case): use the next week
        if n_missing:
            nxt = te_tab["score"].reindex(pd.MultiIndex.from_arrays([lab_te["user"].to_numpy(), wk_te + 1])).to_numpy(dtype=float)
            scores = np.where(np.isnan(scores), nxt, scores)
            wk_te = np.where(np.isnan(te_tab["score"].reindex(key).to_numpy(dtype=float)), wk_te + 1, wk_te)
        assert not np.isnan(scores).any()
        flags = (scores > thr).astype(np.int8)
        available = CUTOFF + pd.to_timedelta((wk_te + 1) * D.WINDOW_DAYS, unit="D")
        lab_tr = data.lab.loc[tr]
        s_tr_sess = tr_tab["score"].reindex(pd.MultiIndex.from_arrays(
            [lab_tr["user"].to_numpy(), D.week_index(lab_tr["start"], CUTOFF)])).dropna().to_numpy()
        meta = r.meta()
        meta.update({"train_min": float(s_tr_sess.min()), "train_max": float(s_tr_sess.max()),
                     "train_quantiles": np.quantile(s_tr_sess, np.linspace(0, 1, 2001)).tolist(),
                     "sessions_scored_with_next_week": n_missing, "scoring": "weekly snapshot graphs, available at week end"})
        pd.DataFrame({"session_id": lab_te["session_id"].to_numpy(), "score": scores, "flag": flags,
                      "available": available}).to_parquet(out, index=False)
        meta.update({"protocol": protocol, "model": model, "seed": seed, "n_train_sessions": int(tr.sum()),
                     "n_test_sessions": int(te.sum()), "wall_seconds": time.time() - t0})
        out.with_suffix(".json").write_text(json.dumps(meta, default=float), encoding="utf-8")
        print(f"[{protocol}] {model} seed {seed}: fit {meta['fit_seconds']:.1f}s (total {meta['wall_seconds']:.0f}s)", flush=True)
        return
    else:
        raise ValueError(model)
    pd.DataFrame({"session_id": lab_te["session_id"].to_numpy(), "score": scores, "flag": flags}).to_parquet(out, index=False)
    meta.update({"protocol": protocol, "model": model, "seed": seed, "n_train_sessions": int(tr.sum()), "n_test_sessions": int(te.sum()),
                 "wall_seconds": time.time() - t0})
    out.with_suffix(".json").write_text(json.dumps(meta, default=float), encoding="utf-8")
    print(f"[{protocol}] {model} seed {seed}: fit {meta['fit_seconds']:.1f}s score {meta['score_seconds']:.1f}s "
          f"(total {meta['wall_seconds']:.0f}s)", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--protocols", nargs="*", default=list(PLAN))
    ap.add_argument("--models", nargs="*", default=None)
    ap.add_argument("--seeds", nargs="*", type=int, default=SEEDS)
    a = ap.parse_args()
    save_json("hardware.json", hardware())
    data = Data()
    for protocol in a.protocols:
        for model in PLAN[protocol]:
            if a.models and model not in a.models:
                continue
            for seed in a.seeds:
                run_one(data, protocol, model, seed)
    print("done", flush=True)


if __name__ == "__main__":
    main()
