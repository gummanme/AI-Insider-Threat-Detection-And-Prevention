"""Evaluate the existing detection models against CERT r4.2 ground truth.

The CERT answers list every malicious event of the 70 r4.2 insiders. A session is labelled malicious when it
contains one of those events (event-level labels). A second, looser definition counts every session of an
insider that overlaps their attack window (window labels).

Inputs : datasets/processed/{final_risk_scores, master_timeline}.parquet, datasets/iam/answers/
Output : docs/MODEL_EVALUATION_CERT_LABELS.md and reports/cert_label_evaluation.json

    python scripts/analysis/evaluate_models_with_cert_labels.py
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[2]
PROC = ROOT / "datasets" / "processed"
ANS = ROOT / "datasets" / "iam" / "answers"

SCORES = {
    "Isolation Forest": "if_score_norm",
    "LSTM Autoencoder": "lstm_score_norm",
    "GNN (GraphSAGE)": "gnn_score_norm",
    "CNN Autoencoder": "cnn_score_norm",
    "Fusion (final_risk_score)": "final_risk_score",
}
FLAGS = {"IF flag": "if_flag", "LSTM flag": "lstm_flag", "GNN flag": "gnn_flag", ">=2 models agree": "agree2",
         "All 3 agree": "all_three_flag", "High band": "high"}
KS = [50, 100, 500, 1190, 5000]


# ------------------------------------------------------------------------------- metrics
def roc_auc(y: np.ndarray, s: np.ndarray) -> float:
    r = pd.Series(s).rank(method="average").to_numpy()
    p = y.sum()
    n = len(y) - p
    return float((r[y == 1].sum() - p * (p + 1) / 2) / (p * n))


def average_precision(y: np.ndarray, s: np.ndarray) -> float:
    order = np.argsort(-s, kind="mergesort")
    yy = y[order]
    tp = np.cumsum(yy)
    prec = tp / np.arange(1, len(yy) + 1)
    return float((prec * yy).sum() / max(yy.sum(), 1))


def at_k(y: np.ndarray, s: np.ndarray, k: int) -> tuple[float, float]:
    top = np.argsort(-s, kind="mergesort")[:k]
    hits = y[top].sum()
    return float(hits / k), float(hits / max(y.sum(), 1))


def prf(y: np.ndarray, f: np.ndarray) -> dict:
    tp = int(((f == 1) & (y == 1)).sum())
    fp = int(((f == 1) & (y == 0)).sum())
    fn = int(((f == 0) & (y == 1)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"flagged": int(f.sum()), "tp": tp, "precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0}


# ---------------------------------------------------------------------------------- data
def load() -> tuple[pd.DataFrame, pd.DataFrame]:
    cols = ["session_id", "user", "pc", *SCORES.values(), "risk_category", "if_flag", "lstm_flag", "gnn_flag",
            "flag_count", "all_three_flag"]
    fr = pq.read_table(PROC / "final_risk_scores.parquet", columns=list(dict.fromkeys(cols))).to_pandas()
    ins = pd.read_csv(ANS / "insiders.csv", dtype=str)
    ins = ins[ins["dataset"] == "4.2"].copy()
    ins["scenario"] = ins["scenario"].astype(int)
    ins["start"] = pd.to_datetime(ins["start"], format="%m/%d/%Y %H:%M:%S")
    ins["end"] = pd.to_datetime(ins["end"], format="%m/%d/%Y %H:%M:%S")

    # event id -> scenario. Scenario 3 insiders also act from their supervisor's account, so the
    # scenario comes from the answer file, not from the session's user.
    bad: dict[str, int] = {}
    for f in ANS.glob("r4.2-*.csv"):
        sc = int(f.name.split("-")[1])
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(",", 2)
            if len(parts) > 1:
                bad[parts[1].strip()] = sc
    bad_ids = set(bad)

    tl = pq.read_table(PROC / "master_timeline.parquet", columns=["event_id", "session_id", "user", "timestamp"]).to_pandas()
    sess = tl.groupby("session_id").agg(start=("timestamp", "min"), end=("timestamp", "max")).reset_index()
    hit = tl.loc[tl["event_id"].isin(bad_ids), ["session_id", "event_id"]]
    mal_sc = hit.assign(sc=hit["event_id"].map(bad)).groupby("session_id")["sc"].max()
    malicious = set(mal_sc.index)
    fr = fr.merge(sess, on="session_id", how="left")
    fr["y_event"] = fr["session_id"].isin(malicious).astype(int)
    win = ins.set_index("user")
    fr["scenario"] = fr["user"].map(win["scenario"]).fillna(0).astype(int)
    st, en = fr["user"].map(win["start"]), fr["user"].map(win["end"])
    fr["y_window"] = ((fr["scenario"] > 0) & (fr["end"] >= st.dt.normalize()) & (fr["start"] <= en + pd.Timedelta(days=1))).astype(int)
    fr["mal_scenario"] = fr["session_id"].map(mal_sc).fillna(0).astype(int)
    fr["agree2"] = (fr["flag_count"] >= 2).astype(int)
    fr["high"] = (fr["risk_category"] == "HIGH").astype(int)
    fr.attrs["events_in_answers"] = len(bad_ids)
    fr.attrs["answer_events_found"] = int(tl["event_id"].isin(bad_ids).sum())
    return fr, ins


# ------------------------------------------------------------------------------ evaluation
def score_table(df: pd.DataFrame, label: str) -> list[dict]:
    y = df[label].to_numpy()
    rows = []
    for name, col in SCORES.items():
        s = df[col].to_numpy(dtype=float)
        row = {"model": name, "roc_auc": roc_auc(y, s), "pr_auc": average_precision(y, s)}
        for k in KS:
            row[f"p@{k}"], row[f"r@{k}"] = at_k(y, s, k)
        rows.append(row)
    return rows


def user_level(df: pd.DataFrame, ins: pd.DataFrame) -> list[dict]:
    insiders = set(ins["user"])
    out = []
    for name, col in SCORES.items():
        u = df.groupby("user")[col].max().sort_values(ascending=False)
        ranks = {uid: i + 1 for i, uid in enumerate(u.index)}
        rk = sorted(ranks[x] for x in insiders if x in ranks)
        out.append({"model": name, "insiders_in_top10": sum(r <= 10 for r in rk), "insiders_in_top50": sum(r <= 50 for r in rk),
                    "insiders_in_top100": sum(r <= 100 for r in rk), "median_insider_rank": float(np.median(rk)),
                    "top10_users": list(u.index[:10])})
    return out


def per_scenario(df: pd.DataFrame, col: str = "final_risk_score", k: int = 5000) -> list[dict]:
    top = set(df.nlargest(k, col)["session_id"])
    rows = []
    for sc in (1, 2, 3):
        pos = df[df["mal_scenario"] == sc]
        rows.append({"scenario": sc, "malicious_sessions": len(pos), "accounts": int(pos["user"].nunique()),
                     f"found_in_top{k}": int(pos["session_id"].isin(top).sum()),
                     "median_score": float(pos[col].median()) if len(pos) else None,
                     "medium_or_high": int((pos["risk_category"] != "LOW").sum())})
    return rows


def fusion_ablation(df: pd.DataFrame) -> dict:
    """Pick weights on the earliest 70% of time, report on the latest 30% (labels: event-level)."""
    cut = df["start"].quantile(0.7)
    tr, te = df[df["start"] <= cut], df[df["start"] > cut]
    comps = ["if_score_norm", "lstm_score_norm", "gnn_score_norm", "cnn_score_norm"]
    grid = [w for w in np.array(np.meshgrid(*[np.arange(0, 1.01, 0.25)] * 4)).T.reshape(-1, 4) if abs(w.sum() - 1) < 1e-9]
    best, best_ap = None, -1.0
    for w in grid:
        ap = average_precision(tr["y_event"].to_numpy(), tr[comps].to_numpy() @ w)
        if ap > best_ap:
            best, best_ap = w, ap
    yt = te["y_event"].to_numpy()
    res = {"cutoff": str(cut), "train_sessions": len(tr), "test_sessions": len(te), "test_positives": int(yt.sum()),
           "chosen_weights": dict(zip(["IF", "LSTM", "GNN", "CNN"], [float(x) for x in best])), "train_pr_auc": best_ap,
           "test": {}}
    for name, s in {"current fusion": te["final_risk_score"].to_numpy(),
                    "tuned weights": te[comps].to_numpy() @ best,
                    **{f"{n} alone": te[c].to_numpy() for n, c in zip(["IF", "LSTM", "GNN", "CNN"], comps)}}.items():
        res["test"][name] = {"pr_auc": average_precision(yt, s), "roc_auc": roc_auc(yt, s), "p@500": at_k(yt, s, 500)[0],
                             "r@500": at_k(yt, s, 500)[1]}
    return res


def fmt(x: float, pct: bool = False) -> str:
    return f"{x * 100:.1f}%" if pct else f"{x:.3f}"


def main() -> None:
    df, ins = load()
    n = len(df)
    pos_e, pos_w = int(df["y_event"].sum()), int(df["y_window"].sum())
    res = {"sessions": n, "malicious_sessions_event": pos_e, "malicious_sessions_window": pos_w,
           "insiders": int(ins["user"].nunique()), "insiders_with_labelled_sessions": int(df.loc[df["y_event"] == 1, "user"].nunique()),
           "answer_events": df.attrs["events_in_answers"], "answer_events_in_timeline": df.attrs["answer_events_found"],
           "event": score_table(df, "y_event"), "window": score_table(df, "y_window"),
           "flags": {k: prf(df["y_event"].to_numpy(), df[c].to_numpy()) for k, c in FLAGS.items()},
           "users": user_level(df, ins), "scenarios": per_scenario(df), "ablation": fusion_ablation(df),
           "top_sessions": df.nlargest(20, "final_risk_score")[["user", "final_risk_score", "y_event", "scenario"]].to_dict("records")}
    (ROOT / "reports").mkdir(exist_ok=True)
    (ROOT / "reports" / "cert_label_evaluation.json").write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")

    base = pos_e / n
    L = ["# Model evaluation against CERT r4.2 ground truth", "",
         "Generated by `scripts/analysis/evaluate_models_with_cert_labels.py` from the stored model scores "
         "(`datasets/processed/final_risk_scores.parquet`). The models are unsupervised and did not see the labels.", "",
         "## Labels", "",
         f"* {n:,} sessions; {res['insiders']} insiders in the r4.2 answers; {res['answer_events']:,} malicious events listed, "
         f"{res['answer_events_in_timeline']:,} of them found in the session timeline (the timeline holds logon, device, file and email "
         "events; the answers' web-browsing events are not in it).",
         f"* **Event labels:** a session is malicious if it contains a listed malicious event: **{pos_e:,} sessions** "
         f"({base * 100:.3f}%), on {res['insiders_with_labelled_sessions']} accounts: the insiders plus two supervisors (FAW0032, FBA0348) "
         "whose accounts scenario-3 insiders used to send the mass email.",
         f"* **Window labels:** every session of an insider overlapping their attack window: {pos_w:,} sessions.",
         f"* A random ranking scores PR-AUC = {base:.4f} and ROC-AUC = 0.5.", "",
         "## Session ranking (event labels)", "",
         "| Model | ROC-AUC | PR-AUC | Precision@100 | Precision@1,190 | Recall@1,190 | Recall@5,000 |", "|---|---|---|---|---|---|---|"]
    for r in res["event"]:
        L.append(f"| {r['model']} | {fmt(r['roc_auc'])} | {fmt(r['pr_auc'])} | {fmt(r['p@100'], 1)} | {fmt(r['p@1190'], 1)} | "
                 f"{fmt(r['r@1190'], 1)} | {fmt(r['r@5000'], 1)} |")
    L += ["", "1,190 is the size of the fusion engine's High band, so Precision@1,190 is the precision of a High-only queue ranked by each score.", "",
          "## Session ranking (window labels)", "", "| Model | ROC-AUC | PR-AUC | Precision@1,190 | Recall@5,000 |", "|---|---|---|---|---|"]
    for r in res["window"]:
        L.append(f"| {r['model']} | {fmt(r['roc_auc'])} | {fmt(r['pr_auc'])} | {fmt(r['p@1190'], 1)} | {fmt(r['r@5000'], 1)} |")
    L += ["", "## Flags and bands as classifiers (event labels)", "", "| Rule | Flagged | True positives | Precision | Recall | F1 |", "|---|---|---|---|---|---|"]
    for k, v in res["flags"].items():
        L.append(f"| {k} | {v['flagged']:,} | {v['tp']:,} | {fmt(v['precision'], 1)} | {fmt(v['recall'], 1)} | {fmt(v['f1'])} |")
    L += ["", "## Users (highest session score per user)", "",
          f"There are {res['insiders']} insiders among 1,000 users, so a random ranking puts about 0.7 in the top 10 and 3.5 in the top 50.", "",
          "| Model | Insiders in top 10 | Top 50 | Top 100 | Median insider rank |", "|---|---|---|---|---|"]
    for r in res["users"]:
        L.append(f"| {r['model']} | {r['insiders_in_top10']} | {r['insiders_in_top50']} | {r['insiders_in_top100']} | {r['median_insider_rank']:.0f} |")
    fus = next(r for r in res["users"] if r["model"].startswith("Fusion"))
    L += ["", f"Top 10 users by fused score: {', '.join(fus['top10_users'])}.", "",
          "## By insider scenario (fusion score, event labels)", "",
          "| Scenario | Malicious sessions | Accounts | In top 5,000 | Median fused score | Rated Medium or High |", "|---|---|---|---|---|---|"]
    for r in res["scenarios"]:
        L.append(f"| {r['scenario']} | {r['malicious_sessions']} | {r['accounts']} | {r['found_in_top5000']} | "
                 f"{'' if r['median_score'] is None else fmt(r['median_score'])} | {r['medium_or_high']} |")
    a = res["ablation"]
    L += ["", "## Fusion weights: chosen on earlier data, tested on later data", "",
          f"Weights were grid-searched (steps of 0.25) on sessions up to {a['cutoff'][:10]} ({a['train_sessions']:,} sessions) and tested on the "
          f"{a['test_sessions']:,} later sessions ({a['test_positives']} malicious). Chosen weights: "
          + ", ".join(f"{k} {v:.2f}" for k, v in a["chosen_weights"].items()) + ".", "",
          "| Score on the later sessions | PR-AUC | ROC-AUC | Precision@500 | Recall@500 |", "|---|---|---|---|---|"]
    for k, v in a["test"].items():
        L.append(f"| {k} | {fmt(v['pr_auc'])} | {fmt(v['roc_auc'])} | {fmt(v['p@500'], 1)} | {fmt(v['r@500'], 1)} |")
    hits = sum(r["y_event"] for r in res["top_sessions"])
    L += ["", "## The 20 highest-scored sessions", "",
          f"{hits} of the 20 highest fused scores are malicious sessions. Users in that top 20: "
          + ", ".join(sorted({r['user'] for r in res['top_sessions']})) + ".", "",
          "## What this means", "",
          "* **The fused High band contains no malicious sessions** (0 of 1,190), and none of the 20 highest fused scores is malicious. The top of the "
          "alert queue is dominated by two users who log on to unusually many PCs (AVM0947, a production-line worker with 30 PCs against a "
          "median of 1, and AJF0370, an IT administrator with 661), which the user-level GNN rates as anomalous. Neither is an insider.",
          "* **The GNN is below chance at session level** (ROC-AUC under 0.5): many-device administrators look anomalous in the graph, but the "
          "insiders do not. Because its user score is copied to every session of that user, it pushes whole users, not malicious sessions, to the top.",
          "* **Isolation Forest and the CNN carry real signal in ranking** (session ROC-AUC about 0.82 to 0.85 against 0.5 for chance), and Isolation "
          "Forest puts 4 insiders in its top 10 users and 16 in its top 50 (about 0.7 and 3.5 expected by chance). Their precision at small alert "
          "budgets is still very low, because malicious sessions are 0.13% of all sessions.",
          "* **Weights chosen on earlier data move away from the GNN and LSTM** (IF 0.25, CNN 0.75) and roughly double PR-AUC on later data compared "
          "with the current 0.33/0.33/0.34 fusion, but absolute precision stays below 1%.",
          "* **Scenario 2 (data theft before leaving) produces most malicious sessions but scores low**, consistent with the login-only analysis: "
          "these sessions look like ordinary work.",
          "* For the paper: report these numbers instead of stating that labels are unavailable, present the system as a ranking aid with low "
          "precision, and frame the GNN result and the alert concentration as findings.", "",
          "## Caveats", "",
          "* Scores were produced by unsupervised models trained on all sessions; labels were used only here. The time split above applies to the "
          "fusion weights, not to the base models.",
          "* CERT is synthetic and has 70 insiders, so per-scenario numbers rest on few people.",
          "* Event labels miss malicious web activity, which is not in the session timeline."]
    (ROOT / "docs" / "MODEL_EVALUATION_CERT_LABELS.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
