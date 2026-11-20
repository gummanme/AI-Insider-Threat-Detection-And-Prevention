"""Offline replay of the deployed response policy over the time-ordered test period.

Question: if the detectors' test-period scores had been fed to the IAM layer as alerts, what would the response policy
have done, to whom, and when? The replay imports the deployed code paths unchanged:
  * alert calibration (backend/app/infrastructure/iam/alert_adapter.py: risk_to_100, severity_for, classify_threat),
  * decaying user risk (backend/app/application/iam/risk.py: decay, combine; half-life and carry-over from the policy),
  * the policy engine (backend/app/application/iam/policy_engine.py) with backend/app/policies/response_policy.yaml,
and re-implements only the stateful bookkeeping of EnforcementService.dispatch_planned (already-active actions are not
repeated, privileged accounts need two approvers, confirm-actions are staged, automatic disruptive actions are capped at
10 per 60 s of event time). Nothing is undone, i.e. no analyst intervention: an upper bound on restrictions.

Alert time = when the score exists: the session start, or the end of the week for scores using the weekly graph.
Sources: (a) the deployed weighted fusion, with the deployed policy and with playbooks gated at user risk 70
(playbook_min_risk, added after this replay exposed the problem); (b) the Isolation Forest alone, the best single detector, mapped to the same
0-1 scale by its training min-max (the system's normalisation) so that the same bands apply.

    python eval/policy_replay.py [--seed 0]
Writes results/policy_replay.json.
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter, defaultdict, deque
from pathlib import Path

import numpy as np
import pandas as pd
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import PROC, ROOT, labels, save_json  # noqa: E402

sys.path.insert(0, str(ROOT))
from backend.app.application.iam.policy_engine import PolicyEngine  # noqa: E402
from backend.app.application.iam.risk import combine, decay  # noqa: E402
from backend.app.domain.iam.enums import DISRUPTIVE_ACTIONS, ActionType  # noqa: E402
from backend.app.domain.iam.policy import ResponsePolicy  # noqa: E402
from backend.app.infrastructure.iam.alert_adapter import MIN_ALERT_RISK, classify_threat, risk_to_100, severity_for  # noqa: E402

NON_BLOCKING = {ActionType.MONITOR, ActionType.NOTIFY_ANALYST}
BLOCKING_GROUPS = {
    "restricted (resources/categories)": {ActionType.RESTRICT_RESOURCES, ActionType.BLOCK_CATEGORY},
    "sessions terminated": {ActionType.TERMINATE_SESSIONS},
    "MFA forced": {ActionType.FORCE_MFA},
    "suspension staged": {ActionType.SUSPEND_ACCOUNT},
}


def band(f: float) -> str:
    return "LOW" if f < 0.25 else "MEDIUM" if f < 0.50 else "HIGH" if f < 0.75 else "CRITICAL"


def replay(alerts: pd.DataFrame, policy: ResponsePolicy, privileged: set[str], insiders: set[str], first_mal: dict) -> dict:
    eng = PolicyEngine(policy)
    sg = yaml.safe_load((ROOT / "backend/app/policies/response_policy.yaml").read_text(encoding="utf-8"))["safeguards"]
    win, cap = sg["rate_limit"]["window_seconds"], sg["rate_limit"]["max_auto_disruptive"]
    hl, carry = policy.risk.half_life_hours, policy.risk.carry_over
    risk, last = defaultdict(float), {}
    active: dict[str, set] = defaultdict(set)
    recent_disruptive: deque = deque()
    executed, staged = Counter(), Counter()
    first_block: dict[str, pd.Timestamp] = {}
    users_by_group: dict[str, set] = defaultdict(set)
    staged_reason = Counter()
    per_day = Counter()
    alert_threats = Counter()
    blocking_by_rule = Counter()
    users_by_rule: dict[str, set] = defaultdict(set)
    for a in alerts.itertuples(index=False):
        t = a.at.timestamp()
        u = a.user
        prev = decay(risk[u], t - last.get(u, t), hl)
        risk[u] = combine(prev, a.risk, carry)
        last[u] = t
        alert_threats[a.threat] += 1
        planned = eng.evaluate(threat_type=a.threat, severity=a.severity, risk=risk[u], repeat_count=1)
        for p in planned:
            key = (p.type, tuple(sorted((k, str(v)) for k, v in p.params.items())))
            if key in active[u]:
                continue
            active[u].add(key)
            if u in privileged and p.type not in NON_BLOCKING:
                staged[p.type.value] += 1
                staged_reason["two-person (privileged)"] += 1
                continue
            if p.confirm:
                staged[p.type.value] += 1
                staged_reason["needs confirmation"] += 1
                users_by_group["suspension staged"].add(u)
                continue
            if p.type in DISRUPTIVE_ACTIONS:
                while recent_disruptive and recent_disruptive[0] <= t - win:
                    recent_disruptive.popleft()
                if len(recent_disruptive) >= cap:
                    staged[p.type.value] += 1
                    staged_reason["rate limit"] += 1
                    continue
                recent_disruptive.append(t)
            executed[p.type.value] += 1
            if p.type not in NON_BLOCKING:
                src = p.rule.split(":")[0]          # tier | playbook | severity
                blocking_by_rule[src] += 1
                users_by_rule[src].add(u)
            per_day[a.at.normalize()] += p.type not in NON_BLOCKING
            for g, types in BLOCKING_GROUPS.items():
                if p.type in types:
                    users_by_group[g].add(u)
            if p.type not in NON_BLOCKING and u not in first_block:
                first_block[u] = a.at
    blocked = set(first_block)
    ins_blocked = sorted(blocked & insiders)
    delays = [(first_block[u] - first_mal[u]).total_seconds() / 86400 for u in ins_blocked if u in first_mal]
    groups = {g: {"users": len(s), "insiders": len(s & insiders)} for g, s in users_by_group.items()}
    days = pd.Series(per_day)
    return {"alerts": int(len(alerts)), "alerted_users": int(alerts["user"].nunique()),
            "alerted_insiders": int(len(set(alerts["user"]) & insiders)),
            "alerts_by_severity": alerts["severity"].value_counts().to_dict(), "alerts_by_threat": dict(alert_threats),
            "executed_actions": dict(executed), "staged_actions": dict(staged), "staged_reason": dict(staged_reason),
            "users_with_blocking_action": len(blocked), "insiders_with_blocking_action": len(ins_blocked),
            "non_insiders_with_blocking_action": len(blocked - insiders),
            "by_action_group": groups,
            "blocking_actions_by_rule_source": dict(blocking_by_rule),
            "users_blocked_by_rule_source": {k: {"users": len(v), "insiders": len(v & insiders)} for k, v in users_by_rule.items()},
            "users_blocked_only_by_playbook": len(users_by_rule.get("playbook", set()) - users_by_rule.get("tier", set()) - users_by_rule.get("severity", set())),
            "insider_block_delay_days": {"n": len(delays), "median": float(np.median(delays)) if delays else None,
                                         "values": sorted(round(d, 2) for d in delays)},
            "blocking_actions_per_day": {"days_with_any": int((days > 0).sum()) if len(days) else 0,
                                         "max": int(days.max()) if len(days) else 0,
                                         "median_on_active_days": float(days[days > 0].median()) if len(days) else 0.0}}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import analyze as A
    lab = labels()[["session_id", "user", "start", "y", "mal_scenario", "mal_insider", "first_mal_ts", "y_user"]]
    f = A.frame("time", a.seed, lab)
    metas = f.attrs["metas"]
    feats = pd.read_parquet(PROC / "isolation_forest_features.parquet").set_index("session_id")
    policy = ResponsePolicy.model_validate(yaml.safe_load((ROOT / "backend/app/policies/response_policy.yaml").read_text(encoding="utf-8")))
    emp = pd.read_csv(ROOT / "datasets/iam/export/employees.csv")
    sg = yaml.safe_load((ROOT / "backend/app/policies/response_policy.yaml").read_text(encoding="utf-8"))["safeguards"]
    privileged = set(emp.loc[(emp["is_privileged"].astype(str) == "t") | emp["job_role"].isin(sg["two_person"]["privileged_job_roles"]), "user_id"])
    # accounts that carried malicious sessions in the test period (insiders and impersonated supervisors)
    mal = f[f["y"] == 1]
    insiders = set(mal["user"])
    first_mal = mal.groupby("user")["first_mal_ts"].min().to_dict()
    out = {"seed": a.seed, "test_sessions": int(len(f)), "accounts_with_malicious_test_sessions": len(insiders),
           "test_users": int(f["user"].nunique()), "privileged_accounts": len(privileged), "sources": {}}
    gnn_at = pd.concat([f["start"], f["gnn_available"]], axis=1).max(axis=1)
    sources = {"weighted_fusion": (f["fusion"].to_numpy(), gnn_at),
               "isolation_forest": (A.minmax(f["if"].to_numpy(), metas["if"]), f["start"])}
    variants = [(name, sc, at, policy) for name, (sc, at) in sources.items()]
    variants.insert(1, ("weighted_fusion_playbooks_gated_70", *sources["weighted_fusion"],
                        policy.model_copy(update={"playbook_min_risk": 70.0})))
    for name, score, at, pol in variants:
        df = pd.DataFrame({"session_id": f["session_id"], "user": f["user"], "fused": score, "at": at,
                           "if_flag": f["if_flag"], "lstm_flag": f["lstm_flag"], "gnn_flag": f["gnn_flag"], "y": f["y"]})
        df["risk"] = df["fused"].map(risk_to_100)
        df = df[df["risk"] >= MIN_ALERT_RISK].copy()
        nflags = df[["if_flag", "lstm_flag", "gnn_flag"]].sum(axis=1).to_numpy() if name.startswith("weighted_fusion") else np.ones(len(df), int)
        df["severity"] = [severity_for(band(x), int(n)) for x, n in zip(df["fused"], nflags)]
        fe = feats.loc[df["session_id"]]
        flags = df[["if_flag", "lstm_flag", "gnn_flag"]].rename(columns=lambda c: c[:-5]).astype(bool)
        if name == "isolation_forest":
            flags[:] = False
            flags["if"] = True
        df["threat"] = [classify_threat(r, fl) for r, fl in zip(fe.to_dict("records"), flags.to_dict("records"))]
        df = df.sort_values("at", kind="mergesort")
        r = replay(df, pol, privileged, insiders, first_mal)
        r["playbook_min_risk"] = pol.playbook_min_risk
        r["malicious_sessions_alerted"] = int(df["y"].sum())
        out["sources"][name] = r
        print(f"{name}: {r['alerts']:,} alerts for {r['alerted_users']} users ({r['alerted_insiders']} insiders); "
              f"blocking action for {r['users_with_blocking_action']} users, of which {r['insiders_with_blocking_action']} insiders; "
              f"executed {r['executed_actions']} staged {r['staged_reason']}")
    save_json("policy_replay.json", out)
    print("wrote results/policy_replay.json")


if __name__ == "__main__":
    main()
