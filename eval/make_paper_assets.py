"""Writes every number, table and figure used in the paper from results/ (no hand-typed results).

    python eval/make_paper_assets.py

Inputs : results/metrics/phase2.json, results/scores/**, results/hardware.json, results/soc_e2e.json,
         results/soc_latency.json (optional), results/policy_replay.json (optional), results/labels_summary.json
Outputs: paper/generated/numbers.tex   (\newcommand macros used in the text)
         paper/generated/tab_*.tex     (tables)
         paper/figures/*.pdf           (vector figures)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import RES, ROOT, labels, pr_auc  # noqa: E402

PAPER = ROOT / "paper"
GEN = PAPER / "generated"
FIG = PAPER / "figures"
for d in (GEN, FIG):
    d.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({"font.family": "serif", "font.size": 8, "axes.linewidth": 0.6, "pdf.fonttype": 42,
                     "axes.spines.top": False, "axes.spines.right": False})
COL = {"random": "#bbbbbb", "if": "#1f77b4", "lstm": "#d62728", "gnn": "#2ca02c", "cnn": "#9467bd", "fusion": "#000000",
       "rank_fusion": "#7f7f7f", "lof": "#ff7f0e", "ocsvm": "#8c564b", "dae": "#e377c2"}

macros: dict[str, str] = {}


def mac(name: str, value: str) -> None:
    assert name.isalpha(), name
    macros[name] = value


def f3(x: float | None) -> str:
    return "--" if x is None or (isinstance(x, float) and np.isnan(x)) else f"{x:.3f}"


def f4(x: float | None) -> str:
    return "--" if x is None or (isinstance(x, float) and np.isnan(x)) else f"{x:.4f}"


def ms(d: dict, key: str, fmt=f4) -> str:
    return f"{fmt(d[key]['mean'])}\\,$\\pm$\\,{fmt(d[key]['std'])}"


def write(name: str, text: str) -> None:
    (GEN / name).write_text(text, encoding="utf-8")
    print("wrote", (GEN / name).relative_to(ROOT))


# --------------------------------------------------------------------------------------- tables
DET_ROWS = [("random", None), ("if", "mid"), ("lstm", None), ("gnn", None), ("cnn", None), ("lof", None), ("ocsvm", None), ("dae", None),
            ("fusion", "mid"), ("rank_fusion", None), ("vote_fusion", None)]


def detection_table(P: dict, protocol: str, label: str, caption: str) -> None:
    pr = P["protocols"][protocol]
    best = max(pr["methods"][m]["session"]["pr_auc"]["mean"] for m, _ in DET_ROWS if m in pr["methods"] and m != "random")
    lines = [r"\begin{table*}[!t]", r"\centering", f"\\caption{{{caption}}}", f"\\label{{{label}}}", r"\footnotesize",
             r"\begin{tabular}{@{}lcccccccc@{}}", r"\toprule",
             r"Method & PR-AUC & 95\% CI & ROC-AUC & P@50 & P@100 & P@500 & P@1000 & R@1000 \\", r"\midrule"]
    for m, rule in DET_ROWS:
        if m not in pr["methods"]:
            continue
        if rule:
            lines.append(r"\midrule")
        r = pr["methods"][m]
        s = r["session"]
        prs = ms(s, "pr_auc")
        if abs(s["pr_auc"]["mean"] - best) < 1e-12:
            prs = r"\textbf{" + f4(s["pr_auc"]["mean"]) + r"}\,$\pm$\," + f4(s["pr_auc"]["std"])
        lines.append(f"{r['label']} & {prs} & [{f4(r['ci95']['pr_auc'][0])}, {f4(r['ci95']['pr_auc'][1])}] & {ms(s, 'roc_auc', f3)} & "
                     f"{f3(s['p@50']['mean'])} & {f3(s['p@100']['mean'])} & {f3(s['p@500']['mean'])} & {f3(s['p@1000']['mean'])} & "
                     f"{f3(s['r@1000']['mean'])} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table*}"]
    write(f"tab_detection_{protocol}.tex", "\n".join(lines) + "\n")


def user_table(P: dict) -> None:
    pr = P["protocols"]["time"]
    lines = [r"\begin{table*}[!t]", r"\centering",
             r"\caption{User-level ranking (user score = maximum session score), recall of malicious sessions per scenario inside an "
             r"alert budget of " + f"{P['budget']:,}" + r" sessions, and detection of insiders active in the test period "
             r"(time-ordered protocol; ranking metrics are means over five seeds, scenario and delay columns use seed~0). "
             r"Delay is measured to the time at which the score is available (end of week for scores that use the weekly graph).}",
             r"\label{tab:user}", r"\footnotesize", r"\begin{tabular}{@{}lcccccccc@{}}", r"\toprule",
             r"Method & User PR-AUC & P@10 & P@25 & Rec.\ S1 & Rec.\ S2 & Rec.\ S3 & Insiders det. & Median delay (d) \\", r"\midrule"]
    for m in ("random", "if", "lstm", "gnn", "cnn", "lof", "ocsvm", "dae", "fusion", "rank_fusion", "vote_fusion"):
        if m not in pr["methods"]:
            continue
        r = pr["methods"][m]
        u, sc, de = r["user"], r["scenario"], r["delay"]
        rec = [sc[str(k)]["recall_at_budget"] if str(k) in sc else sc.get(k, {}).get("recall_at_budget") for k in (1, 2, 3)]
        lines.append(f"{r['label']} & {ms(u, 'pr_auc', f3)} & {f3(u['p@10']['mean'])} & {f3(u['p@25']['mean'])} & "
                     f"{f3(rec[0])} & {f3(rec[1])} & {f3(rec[2])} & {de['detected']}/{de['insiders']} & "
                     f"{'--' if de['median_delay_days'] is None else f'{de['median_delay_days']:.1f}'} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table*}"]
    write("tab_user.tex", "\n".join(lines) + "\n")


def ablation_table(P: dict) -> None:
    rows = [("fusion", "Weighted fusion (system)"), ("fusion_no_gnn", "-- without GNN"), ("fusion_no_lstm", "-- without LSTM-AE"),
            ("fusion_no_if", "-- without Isolation Forest"), ("fusion_nopsych", "-- without psychometric attributes"),
            ("if", "Isolation Forest"), ("if_nopsych", "-- without psychometric attributes"),
            ("gnn", "GNN"), ("gnn_nopsych", "-- without psychometric attributes")]
    pr = P["protocols"]["time"]
    lines = [r"\begin{table}[!t]", r"\centering",
             r"\caption{Ablations under the time-ordered protocol (mean\,$\pm$\,std over five seeds).}", r"\label{tab:ablation}",
             r"\footnotesize", r"\begin{tabular}{@{}lccc@{}}", r"\toprule", r"Variant & PR-AUC & ROC-AUC & P@1000 \\", r"\midrule"]
    for m, name in rows:
        if m not in pr["methods"]:
            continue
        s = pr["methods"][m]["session"]
        if m in ("if", "gnn"):
            lines.append(r"\midrule")
        lines.append(f"{name} & {ms(s, 'pr_auc')} & {ms(s, 'roc_auc', f3)} & {f3(s['p@1000']['mean'])} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
    write("tab_ablation.tex", "\n".join(lines) + "\n")


def flags_table(P: dict) -> None:
    fl = P["protocols"]["time"]["flags"]
    names = list(fl[0].keys())
    lines = [r"\begin{table}[!t]", r"\centering",
             r"\caption{Operating points of the binary flags and the High/Critical band on the time-ordered test set "
             r"(mean over five seeds).}", r"\label{tab:flags}", r"\footnotesize", r"\begin{tabular}{@{}lcccc@{}}", r"\toprule",
             r"Flag & Flagged & TP & Precision & Recall \\", r"\midrule"]
    for n in names:
        v = {k: float(np.mean([f[n][k] for f in fl])) for k in ("flagged", "tp", "precision", "recall")}
        lines.append(f"{n.replace('>=', '$\\geq$')} & {v['flagged']:,.0f} & {v['tp']:.1f} & {f4(v['precision'])} & {f3(v['recall'])} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
    write("tab_flags.tex", "\n".join(lines) + "\n")


def runtime_table(P: dict) -> None:
    rt = [r for r in P["runtime"] if r["protocol"] == "time"]
    names = {"if": "Isolation Forest", "lstm": "LSTM-AE", "gnn": "GNN (weekly graphs)", "cnn": "CNN-AE", "lof": "LOF",
             "ocsvm": "One-Class SVM", "dae": "Dense AE", "if_nopsych": "IF (no psych.)", "gnn_nopsych": "GNN (no psych.)"}
    lines = [r"\begin{table}[!t]", r"\centering",
             r"\caption{Training and scoring time on the time-ordered split (mean\,$\pm$\,std over five seeds; "
             r"scoring covers all test sessions or, for the GNN, all test-week graphs).}", r"\label{tab:runtime}", r"\footnotesize",
             r"\begin{tabular}{@{}lrr@{}}", r"\toprule", r"Detector & Training (s) & Scoring (s) \\", r"\midrule"]
    for r in rt:
        lines.append(f"{names.get(r['model'], r['model'])} & {r['fit_mean']:.1f}\\,$\\pm$\\,{(r['fit_std'] or 0):.1f} & {r['score_mean']:.2f} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
    write("tab_runtime.tex", "\n".join(lines) + "\n")


def latency_table(L: dict) -> None:
    rows = [("ingest_ms", "Alert ingestion to enforcement (HTTP round trip)"), ("revoke_check_ms", "Revoked-token check after alert"),
            ("login_decision_ms", "Risk-adaptive sign-in decision"), ("authz_decision_ms", "Authorization decision")]
    lines = [r"\begin{table}[!t]", r"\centering",
             f"\\caption{{Latency of the IAM/response layer over {L['completed']} repeated runs on the local containerized deployment "
             r"(milliseconds).}", r"\label{tab:latency}", r"\footnotesize", r"\begin{tabular}{@{}p{3.6cm}rrrr@{}}", r"\toprule",
             r"Operation & Median & Mean & p95 & Max \\", r"\midrule"]
    for k, n in rows:
        d = L.get(k)
        if d:
            lines.append(f"{n} & {d['median']:.1f} & {d['mean']:.1f} & {d['p95']:.1f} & {d['max']:.1f} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}"]
    write("tab_latency.tex", "\n".join(lines) + "\n")


def replay_table(R: dict) -> None:
    src = R["sources"]
    cols = [("weighted_fusion", "Fusion, deployed"), ("weighted_fusion_playbooks_gated_70", "Fusion, gated"),
            ("isolation_forest", "IF, deployed")]
    n_ins = R["accounts_with_malicious_test_sessions"]

    def row(name, fn):
        return f"{name} & " + " & ".join(fn(src[k]) for k, _ in cols if k in src) + r" \\"

    def grp(g):
        return lambda s: (f"{s['by_action_group'][g]['users']} ({s['by_action_group'][g]['insiders']})"
                          if g in s["by_action_group"] else "0 (0)")
    lines = [r"\begin{table}[!t]", r"\centering",
             r"\caption{Offline replay of the deployed response policy over the time-ordered test period (seed~0), without "
             r"analyst intervention. Counts are accounts; in parentheses, how many of them are among the " + f"{n_ins}" +
             r" accounts with malicious test-period sessions. Alerts are sessions whose calibrated score reaches 40. "
             r"\emph{Deployed}: the response policy as shipped; \emph{gated}: playbooks apply only from user risk 70 "
             r"(\texttt{playbook\_min\_risk}). Negative delays mean the account was blocked before its first malicious event.}",
             r"\label{tab:replay}", r"\footnotesize", r"\begin{tabular}{@{}p{3.1cm}rrr@{}}", r"\toprule",
             "Alert source & " + " & ".join(n for k, n in cols if k in src) + r" \\", r"\midrule",
             row("Alerts (sessions)", lambda s: f"{s['alerts']:,}"),
             row("Malicious sessions among alerts", lambda s: f"{s['malicious_sessions_alerted']}"),
             row("Alerted accounts", lambda s: f"{s['alerted_users']} ({s['alerted_insiders']})"),
             row("Any blocking action executed", lambda s: f"{s['users_with_blocking_action']} ({s['insiders_with_blocking_action']})"),
             row("-- resources/categories restricted", grp("restricted (resources/categories)")),
             row("-- sessions terminated", grp("sessions terminated")),
             row("-- suspension staged for a lead", grp("suspension staged")),
             row("Actions staged: two-person rule", lambda s: f"{s['staged_reason'].get('two-person (privileged)', 0)}"),
             row("Actions staged: rate limit", lambda s: f"{s['staged_reason'].get('rate limit', 0)}"),
             row("Accounts blocked only by playbooks", lambda s: f"{s.get('users_blocked_only_by_playbook', 0)}"),
             row("Median days, first malicious event to first block",
                 lambda s: "--" if s["insider_block_delay_days"]["median"] is None else f"{s['insider_block_delay_days']['median']:.1f}"),
             r"\bottomrule", r"\end{tabular}", r"\end{table}"]
    write("tab_replay.tex", "\n".join(lines) + "\n")
    fu = src["weighted_fusion"]
    mac("RpAlerts", f"{fu['alerts']:,}")
    mac("RpUsers", str(fu["alerted_users"]))
    mac("RpBlocked", str(fu["users_with_blocking_action"]))
    mac("RpBlockedIns", str(fu["insiders_with_blocking_action"]))
    mac("RpBlockedInnocent", str(fu["non_insiders_with_blocking_action"]))
    mac("RpInsAccounts", str(n_ins))
    mac("RpTestUsers", str(R["test_users"]))
    mac("RpRateStaged", str(fu["staged_reason"].get("rate limit", 0)))
    mac("RpTwoPerson", str(fu["staged_reason"].get("two-person (privileged)", 0)))
    mac("RpMalAlerted", str(fu["malicious_sessions_alerted"]))
    md = fu["insider_block_delay_days"]["median"]
    mac("RpDelay", "--" if md is None else f"{md:.1f}")
    ins_rate = fu["insiders_with_blocking_action"] / n_ins
    oth_rate = fu["non_insiders_with_blocking_action"] / (R["test_users"] - n_ins)
    mac("RpInsRate", f"{100 * ins_rate:.0f}")
    mac("RpOthRate", f"{100 * oth_rate:.0f}")
    mac("RpPlaybookOnly", str(fu.get("users_blocked_only_by_playbook", 0)))
    ga = src.get("weighted_fusion_playbooks_gated_70")
    if ga:
        mac("RpGBlocked", str(ga["users_with_blocking_action"]))
        mac("RpGBlockedIns", str(ga["insiders_with_blocking_action"]))
        mac("RpGBlockedInnocent", str(ga["non_insiders_with_blocking_action"]))
        mac("RpGInsRate", f"{100 * ga['insiders_with_blocking_action'] / n_ins:.0f}")
        mac("RpGOthRate", f"{100 * ga['non_insiders_with_blocking_action'] / (R['test_users'] - n_ins):.0f}")
    io = src.get("isolation_forest")
    if io:
        mac("RpIFAlerts", f"{io['alerts']:,}")
        mac("RpIFBlocked", str(io["users_with_blocking_action"]))
        mac("RpIFBlockedIns", str(io["insiders_with_blocking_action"]))


# --------------------------------------------------------------------------------------- figures
def pr_curves(lab: pd.DataFrame) -> None:
    import analyze as A
    fig, axes = plt.subplots(1, 2, figsize=(7.0, 2.5))
    for ax, protocol, title in ((axes[0], "time", "Time-ordered"), (axes[1], "time_user", "Time-ordered, user-disjoint")):
        f = A.frame(protocol, 0, lab)
        if f is None:
            continue
        y = f["y"].to_numpy()
        for m, name in (("if", "Isolation Forest"), ("lstm", "LSTM-AE"), ("gnn", "GNN"), ("cnn", "CNN-AE"), ("lof", "LOF"),
                        ("fusion", "Weighted fusion"), ("rank_fusion", "Mean-rank fusion")):
            if m not in f:
                continue
            s = f[m].to_numpy()
            o = np.argsort(-s, kind="mergesort")
            tp = np.cumsum(y[o])
            prec, rec = tp / np.arange(1, len(y) + 1), tp / y.sum()
            ax.plot(rec, prec, lw=1.0 if m != "fusion" else 1.4, color=COL.get(m), ls="--" if m == "rank_fusion" else "-",
                    label=f"{name} ({pr_auc(y, s):.4f})")
        ax.axhline(y.mean(), color="#999999", lw=0.6, ls=":", label=f"Prevalence ({y.mean():.4f})")
        ax.set_yscale("log")
        ax.set_ylim(max(y.mean() / 5, 1e-4), 1)
        ax.set_xlim(0, 1)
        ax.set_xlabel("Recall")
        ax.set_ylabel("Precision (log)")
        ax.set_title(f"{title} (seed 0)", fontsize=8)
        ax.legend(fontsize=5.5, frameon=False, loc="upper right")
    fig.tight_layout()
    fig.savefig(FIG / "pr_curves.pdf")
    plt.close(fig)
    print("wrote paper/figures/pr_curves.pdf")


def weight_grid_fig(P: dict) -> None:
    g = pd.DataFrame(P["protocols"]["time"]["weight_grid"])
    piv = g.pivot(index="w_lstm", columns="w_if", values="pr_auc_mean")
    fig, ax = plt.subplots(figsize=(3.4, 2.7))
    im = ax.imshow(piv.to_numpy(), origin="lower", cmap="viridis", aspect="auto")
    ax.set_xticks(range(len(piv.columns)), [f"{x:.1f}" for x in piv.columns], rotation=90)
    ax.set_yticks(range(len(piv.index)), [f"{x:.1f}" for x in piv.index])
    ax.set_xlabel(r"$w_{\mathrm{IF}}$")
    ax.set_ylabel(r"$w_{\mathrm{LSTM}}$  ($w_{\mathrm{GNN}}=1-w_{\mathrm{IF}}-w_{\mathrm{LSTM}}$)")
    ix = list(piv.columns).index(0.3)
    iy = list(piv.index).index(0.3)
    ax.plot(ix, iy, marker="o", mfc="none", mec="white", ms=7)
    cb = fig.colorbar(im, ax=ax)
    cb.set_label("PR-AUC (mean of 5 seeds)")
    fig.tight_layout()
    fig.savefig(FIG / "weight_grid.pdf")
    plt.close(fig)
    print("wrote paper/figures/weight_grid.pdf")


def delay_fig(P: dict) -> None:
    pr = P["protocols"]["time"]["methods"]
    fig, ax = plt.subplots(figsize=(3.4, 2.3))
    top = 0.0
    for m, name in (("random", "Random ranking"), ("if", "Isolation Forest"), ("lstm", "LSTM-AE"), ("gnn", "GNN"),
                    ("fusion", "Weighted fusion"), ("rank_fusion", "Mean-rank fusion")):
        if m not in pr:
            continue
        per = pr[m]["delay"]["per_insider"]
        n = len(per)
        d = np.sort([r["delay_days"] for r in per if r["detected"]])
        if len(d) == 0:
            ax.plot([], [], color=COL.get(m), label=f"{name} (0/{n})")
            continue
        xs = np.concatenate([[0], d])
        ys = np.concatenate([[0], np.arange(1, len(d) + 1) / n])
        top = max(top, ys[-1])
        ax.step(xs, ys, where="post", color=COL.get(m), lw=1.0, ls="--" if m == "rank_fusion" else "-", label=f"{name} ({len(d)}/{n})")
    ax.set_xlabel("Days from first malicious event to alert")
    ax.set_ylabel("Share of test-period insiders")
    ax.set_ylim(0, min(1.0, top + 0.1))
    ax.legend(fontsize=6, frameon=False, loc="upper left")
    fig.tight_layout()
    fig.savefig(FIG / "delay.pdf")
    plt.close(fig)
    print("wrote paper/figures/delay.pdf")


def architecture_fig() -> None:
    """Block diagram of the implemented system (boxes and arrows only; drawn with matplotlib as a vector PDF)."""
    fig, ax = plt.subplots(figsize=(7.16, 3.0))
    ax.set_xlim(0, 101)
    ax.set_ylim(0, 42)
    ax.axis("off")
    FS = 5.0

    def box(x, y, w, h, text, fc="#f2f2f2", fs=FS):
        ax.add_patch(matplotlib.patches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.2,rounding_size=0.6", fc=fc, ec="#333333", lw=0.5))
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, linespacing=1.15)

    def arrow(x0, y0, x1, y1):
        ax.annotate("", xy=(x1, y1), xytext=(x0, y0), arrowprops=dict(arrowstyle="-|>", lw=0.5, color="#333333", mutation_scale=5,
                                                                      shrinkA=0, shrinkB=0))

    det, iam, resp, oth = "#e8f0fb", "#eaf6ea", "#fdf0e3", "#f5f5f5"
    ax.text(0.5, 40.3, "Detection layer (batch)", fontsize=6.2, weight="bold")
    ax.text(48, 40.3, "IAM and response layer (online service: FastAPI, PostgreSQL, Redis)", fontsize=6.2, weight="bold")
    box(0.5, 28, 9.5, 8, "CERT r4.2\nlogon, device,\nfile, e-mail")
    box(12, 28, 9.5, 8, "Sessions\nper (user, PC)\nlogon to logoff")
    arrow(10.3, 32, 11.7, 32)
    dets = [("Isolation Forest\n16 session features", det), ("LSTM autoencoder\nevent sequence", det),
            ("GraphSAGE graph AE\nweekly user-PC graph", det), ("CNN autoencoder\n(evaluated, not fused)", oth)]
    for i, (t, c) in enumerate(dets):
        y = 33 - i * 7.6
        box(24, y, 15, 5.4, t, fc=c)
        arrow(21.8, 32, 23.7, y + 2.7)
    box(24, 2, 15, 5.4, "SHAP (IF only) and\ntemplate evidence report", fc=oth)
    box(41.5, 22, 10, 8, "Weighted\nfusion\n+ risk bands", fc=det)
    for i in range(3):
        arrow(39.3, 35.7 - i * 7.6, 41.2, 26)
    box(54, 22, 10, 8, "Alert calibration\nscore 0-100,\nthreat category", fc=iam)
    arrow(51.8, 26, 53.7, 26)
    box(67, 22, 9.5, 8, "Decaying\nuser risk\n(half-life 24 h)", fc=iam)
    arrow(64.3, 26, 66.7, 26)
    right = [("Risk-adaptive sign-in\nallow / step-up / hold / deny", iam, 33), ("Authorization\nRBAC + ABAC + JIT roles", iam, 24.5),
             ("Response policy (YAML)\nrisk tiers + playbooks", resp, 16)]
    for t, c, y in right:
        box(79.5, y, 20, 6, t, fc=c)
        arrow(76.8, 26, 79.2, y + 3)
    box(78.5, 5, 21.5, 7, "Safeguards: staged suspension,\ntwo-person rule, no self-action,\nrate limit, undo", fc=resp)
    arrow(89.5, 15.7, 89.5, 12.3)
    box(56, 5, 20, 7, "Enforcement adapters\nmock (implemented);\nIdP / EDR / proxy (stubs)", fc=resp)
    arrow(78.2, 8.5, 76.3, 8.5)
    box(41.5, 13, 12, 6, "SOC console\n(WebSocket),\nemployee portal", fc=oth)
    box(41.5, 3, 12, 8, "Hash-chained\naudit log\n(SHA-256,\nappend-only)", fc=oth)
    arrow(55.7, 8.5, 53.8, 8)
    fig.savefig(FIG / "architecture.pdf", bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)
    print("wrote paper/figures/architecture.pdf")


# --------------------------------------------------------------------------------------- macros
def number_macros(P: dict, H: dict, E: dict, L: dict | None, S: dict) -> None:
    t = P["protocols"]["time"]
    tm = t["methods"]
    name = {"if": "IF", "lstm": "LSTM", "gnn": "GNN", "cnn": "CNN", "lof": "LOF", "ocsvm": "OCSVM", "dae": "DAE", "fusion": "Fusion",
            "rank_fusion": "RankFusion", "vote_fusion": "Vote", "random": "Random", "fusion_no_gnn": "FusionNoGNN", "fusion_no_lstm": "FusionNoLSTM",
            "fusion_no_if": "FusionNoIF", "fusion_nopsych": "FusionNoPsych", "if_nopsych": "IFNoPsych", "gnn_nopsych": "GNNNoPsych"}
    for proto, tag in (("time", "T"), ("time_user", "U")):
        if proto not in P["protocols"]:
            continue
        for m, r in P["protocols"][proto]["methods"].items():
            n = name[m]
            mac(f"{tag}{n}PR", f4(r["session"]["pr_auc"]["mean"]))
            mac(f"{tag}{n}PRsd", f4(r["session"]["pr_auc"]["std"]))
            mac(f"{tag}{n}ROC", f3(r["session"]["roc_auc"]["mean"]))
            mac(f"{tag}{n}Phk", f3(r["session"]["p@1000"]["mean"]))
            mac(f"{tag}{n}Rhk", f3(r["session"]["r@1000"]["mean"]))
            mac(f"{tag}{n}CIlo", f4(r["ci95"]["pr_auc"][0]))
            mac(f"{tag}{n}CIhi", f4(r["ci95"]["pr_auc"][1]))
            mac(f"{tag}{n}UserPR", f3(r["user"]["pr_auc"]["mean"]))
            mac(f"{tag}{n}Det", str(r["delay"]["detected"]))
            mac(f"{tag}{n}Ins", str(r["delay"]["insiders"]))
            md = r["delay"]["median_delay_days"]
            mac(f"{tag}{n}Delay", "--" if md is None else f"{md:.1f}")
        mac(f"{tag}Prev", f"{P['protocols'][proto]['prevalence']:.5f}")
        mac(f"{tag}TestSessions", f"{P['protocols'][proto]['test_sessions']:,}")
        mac(f"{tag}TestMal", f"{P['protocols'][proto]['test_malicious']:,}")
    rd = t.get("random_insiders_detected")
    if rd:
        mac("RandDetMean", f"{rd['mean']:.1f}")
        mac("RandDetPnf", f"{rd['p95']:.0f}")
    best = max(t["weight_grid"], key=lambda r: r["pr_auc_mean"])
    mac("GridBestIF", f"{best['w_if']:.1f}")
    mac("GridBestLSTM", f"{best['w_lstm']:.1f}")
    mac("GridBestGNN", f"{best['w_gnn']:.1f}")
    mac("GridBestPR", f4(best["pr_auc_mean"]))
    g = t["grouping"]["fusion"]
    mac("GroupSess", f"{g['session_alerts']:,}")
    mac("GroupUsers", f"{g['user_alerts']:,}")
    mac("GroupUserDays", f"{g['user_day_alerts']:,}")
    mac("GroupMal", f"{g['malicious_sessions_in_alerts']:,}")
    mac("GroupIns", f"{g['insiders_hit']}")
    gi = t["grouping"]["if"]
    mac("GroupIFUsers", f"{gi['user_alerts']:,}")
    mac("GroupIFUserDays", f"{gi['user_day_alerts']:,}")
    mac("GroupIFMal", f"{gi['malicious_sessions_in_alerts']:,}")
    fl = t["flags"]
    hi = "Fusion High or Critical"
    mac("HighFlagged", f"{np.mean([f[hi]['flagged'] for f in fl]):,.0f}")
    mac("HighTP", f"{np.mean([f[hi]['tp'] for f in fl]):.1f}")
    mac("Budget", f"{P['budget']:,}")
    mac("HwCPU", H.get("cpu", "").replace("(R)", "").replace("(TM)", ""))
    mac("HwRAM", str(H.get("ram_gb", "")))
    mac("HwGPU", str(H.get("gpu", "")))
    mac("HwTorch", str(H.get("torch", "")).replace("+", r"+"))
    mac("HwPython", str(H.get("python", "")))
    mac("EtoEPassed", str(E["passed"]))
    mac("EtoETotal", str(E["total"]))
    if L:
        mac("LatRuns", str(L["completed"]))
        mac("LatIngestMed", f"{L['ingest_ms']['median']:.1f}")
        mac("LatIngestPnf", f"{L['ingest_ms']['p95']:.1f}")
        mac("LatRevoked", str(L["revoked_at_first_check"]))
        mac("LatDenied", str(L["denied_after_alert"]))
        mac("LatAuthzMed", f"{L['authz_decision_ms']['median']:.1f}")
        mac("LatLoginMed", f"{L['login_decision_ms']['median']:.1f}")
        mac("LatLoginPnf", f"{L['login_decision_ms']['p95']:.1f}")
        mac("LatLoginMax", f"{L['login_decision_ms']['max']:.0f}")
    mac("Sessions", f"{S['sessions']:,}")
    mac("MalSessions", f"{S['malicious_sessions']:,}")
    lines = ["% generated by eval/make_paper_assets.py from results/ -- do not edit"]
    lines += [f"\\newcommand{{\\{k}}}{{{v}}}" for k, v in sorted(macros.items())]
    write("numbers.tex", "\n".join(lines) + "\n")


def main() -> None:
    P = json.loads((RES / "metrics" / "phase2.json").read_text(encoding="utf-8"))
    H = json.loads((RES / "hardware.json").read_text(encoding="utf-8"))
    E = json.loads((RES / "soc_e2e.json").read_text(encoding="utf-8"))
    S = json.loads((RES / "labels_summary.json").read_text(encoding="utf-8"))
    lp = RES / "soc_latency.json"
    L = json.loads(lp.read_text(encoding="utf-8")) if lp.exists() else None
    detection_table(P, "time", "tab:det-time",
                    "Session-level detection on the time-ordered test set (" + f"{P['protocols']['time']['test_sessions']:,}" +
                    r" sessions, " + f"{P['protocols']['time']['test_malicious']}" + r" malicious). Mean\,$\pm$\,std over five seeds; "
                    r"95\% CI from user-level bootstrap pooled over seeds. Random ranking gives PR-AUC equal to the prevalence ("
                    + f"{P['protocols']['time']['prevalence']:.5f}" + ").")
    if "time_user" in P["protocols"]:
        detection_table(P, "time_user", "tab:det-user",
                        r"Session-level detection under the time-ordered and user-disjoint protocol (held-out users only; "
                        r"mean\,$\pm$\,std over five seeds, each with a different held-out user set). Prevalence "
                        + f"{P['protocols']['time_user']['prevalence']:.5f}" + ".")
    user_table(P)
    ablation_table(P)
    flags_table(P)
    runtime_table(P)
    if L:
        latency_table(L)
    rp = RES / "policy_replay.json"
    if rp.exists():
        replay_table(json.loads(rp.read_text(encoding="utf-8")))
    lab = labels()[["session_id", "user", "start", "y", "mal_scenario", "mal_insider", "first_mal_ts", "y_user"]]
    pr_curves(lab)
    weight_grid_fig(P)
    delay_fig(P)
    architecture_fig()
    number_macros(P, H, E, L, S)


if __name__ == "__main__":
    main()
