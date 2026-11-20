"""Phase B, step B4c: validate the live shadow scores. Read-only.

    .venv-eval/Scripts/python scripts/shadow_validate.py

Checks, written to results/phase_b/shadow_validation.json:
  1. completeness: every test-period session has exactly one shadow row (source cert_replay, current model version);
  2. parity: live API scores == the evaluated offline scores (results/scores/time/if_nopsych/seed0.parquet);
  3. label metrics from the LIVE scores (same definitions as eval/common.py and the paper);
  4. what shadow alerts would have meant: precision of would-alerts, insiders reached, disruptive actions planned;
  5. comparison with existing SOC alerts: test-generated alerts are EXCLUDED (backend/app/domain/detection/test_data.py),
     genuine demo alerts are matched to shadow scores by session id;
  6. isolation: alert, action, restriction, audit, access, account and Redis-risk state equal the pre-deployment
     snapshot (db_backups/2026-11-20_pre_phase_b/counts_before.txt).
Only rows with source 'cert_replay' are used; labels are read here and nowhere in the scoring path.
"""
from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))
sys.path.insert(0, str(ROOT))
from common import CUTOFF, RES, at_k, pr_auc, roc_auc  # noqa: E402
from backend.app.domain.detection.test_data import VALIDATION_SOURCES, is_test_alert  # noqa: E402

VERSION = "if_nopsych-v1"
SNAPSHOT = ROOT.parent.parent / "db_backups" / "2026-11-20_pre_phase_b" / "counts_before.txt"
DISRUPTIVE = {"terminate_sessions", "suspend_account", "lock_account", "block_device", "hold_device_logins",
              "restrict_resources", "block_category", "time_deny", "revoke_elevated", "force_mfa"}


def psql_csv(sql: str) -> pd.DataFrame:
    cmd = ["docker", "exec", "insider_postgres", "sh", "-c",
           f'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "\\copy ({sql}) to stdout with csv header"']
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=600, check=True).stdout
    return pd.read_csv(io.StringIO(out))


def psql_val(sql: str) -> str:
    cmd = ["docker", "exec", "insider_postgres", "sh", "-c", f'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -c "{sql}"']
    return subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=True).stdout.strip()


def main() -> None:
    rep: dict = {"model_version": VERSION, "validation_sources": sorted(VALIDATION_SOURCES)}
    sh = psql_csv(f"SELECT session_id, user_id, score, risk, would_alert, would_tier, would_threat_type, "
                  f"would_actions::text AS would_actions, source FROM shadow_scores WHERE model_version = '{VERSION}'")
    rep["rows_by_source"] = sh["source"].value_counts().to_dict()
    sh = sh[sh["source"].isin(VALIDATION_SOURCES)].copy()
    sh["would_alert"] = sh["would_alert"].astype(str).str.lower().isin(["t", "true", "1"])

    lab = pd.read_parquet(RES / "labels" / "session_labels.parquet", columns=["session_id", "user", "start", "y", "y_user"])
    test = lab[lab["start"] >= CUTOFF]
    df = test.merge(sh, on="session_id", how="left")
    rep["completeness"] = {"test_period_sessions": int(len(test)), "shadow_rows": int(len(sh)),
                           "missing": int(df["score"].isna().sum()), "duplicate_sessions": int(sh["session_id"].duplicated().sum()),
                           "user_mismatch": int((df["user_id"].notna() & (df["user_id"] != df["user"])).sum())}

    ref = pd.read_parquet(RES / "scores" / "time" / "if_nopsych" / "seed0.parquet")[["session_id", "score"]]
    par = ref.merge(sh[["session_id", "score"]], on="session_id", suffixes=("_offline", "_live"))
    rep["parity_live_vs_offline"] = {"sessions": int(len(par)),
                                     "max_abs_diff": float(np.abs(par["score_offline"] - par["score_live"]).max())}

    y, s = df["y"].to_numpy().astype(int), df["score"].to_numpy()
    sess = {"pr_auc": pr_auc(y, s), "roc_auc": roc_auc(y, s), "malicious": int(y.sum()), "prevalence": float(y.mean())}
    for k in (100, 1000):
        sess[f"p@{k}"], sess[f"r@{k}"] = at_k(y, s, k)
    u = df.groupby("user").agg(s=("score", "max"), y=("y", "max"))
    rep["label_metrics_from_live_scores"] = {"session": sess, "user_level_max_score": {
        "pr_auc": pr_auc(u["y"].to_numpy(), u["s"].to_numpy()), "roc_auc": roc_auc(u["y"].to_numpy(), u["s"].to_numpy()),
        "users": int(len(u)), "insider_accounts": int(u["y"].sum())}}

    wa = df[df["would_alert"]]
    hi = df[df["risk"] >= 70]
    acts = wa["would_actions"].apply(lambda t: {a["type"] for a in json.loads(t)} if isinstance(t, str) else set())
    disruptive = wa[acts.apply(lambda x: bool(x & DISRUPTIVE))]
    ins_users = set(df.loc[df["y"] == 1, "user"])
    rep["would_have_done"] = {
        "would_alert_sessions": int(len(wa)), "would_alert_rate": float(len(wa) / len(df)),
        "malicious_among_would_alerts": int(wa["y"].sum()),
        "precision": float(wa["y"].mean()) if len(wa) else None,
        "random_expected_malicious_at_same_volume": float(len(wa) * y.mean()),
        "high_tier_sessions": int(len(hi)), "malicious_among_high": int(hi["y"].sum()),
        "users_with_a_would_alert": int(wa["user"].nunique()),
        "insider_accounts_with_a_would_alert": int(len(set(wa["user"]) & ins_users)),
        "insider_accounts_in_test_period": int(len(ins_users)),
        "sessions_with_disruptive_plan": int(len(disruptive)),
        "users_who_would_be_restricted": int(disruptive["user"].nunique()),
        "innocent_users_who_would_be_restricted": int(len(set(disruptive["user"]) - ins_users)),
        "by_tier": wa["would_tier"].value_counts().to_dict(),
        "by_threat_type": wa["would_threat_type"].value_counts().to_dict(),
    }

    al = psql_csv("SELECT id, ext_id, user_id, model, risk_score, status, created_at FROM soc_alerts")
    al["is_test"] = [is_test_alert(int(i), m, e) for i, m, e in zip(al["id"], al["model"], al["ext_id"].fillna(""))]
    gen = al[~al["is_test"]].merge(sh[["session_id", "risk", "would_alert"]], left_on="ext_id", right_on="session_id", how="left")
    gen = gen.merge(lab[["session_id", "y", "start"]], on="session_id", how="left")
    test_al = al[al["is_test"]]
    rep["existing_soc_alerts"] = {
        "total": int(len(al)), "test_generated_excluded": int(len(test_al)),
        "test_generated_by_model": test_al["model"].value_counts().to_dict(),
        "test_generated_matching_a_shadow_session": int(test_al["ext_id"].isin(sh["session_id"]).sum()),
        "genuine": int(len(gen)),
        "genuine_with_session_in_test_period": int(gen["risk"].notna().sum()),
        "genuine_in_test_period_shadow_would_alert": int(gen["would_alert"].fillna(False).astype(bool).sum()),
        "genuine_in_test_period_malicious": int(gen.loc[gen["risk"].notna(), "y"].fillna(0).sum()),
        "genuine_matches": gen.loc[gen["risk"].notna(), ["id", "user_id", "model", "risk_score", "risk", "would_alert", "y"]]
            .rename(columns={"risk_score": "fusion_alert_risk", "risk": "shadow_risk", "y": "malicious"}).to_dict("records"),
    }

    after = {}
    for k, sql in {"soc_alerts": "SELECT count(*) FROM soc_alerts", "enforcement_actions": "SELECT count(*) FROM enforcement_actions",
                   "user_restrictions": "SELECT count(*) FROM user_restrictions", "audit_log": "SELECT count(*) FROM audit_log",
                   "access_events": "SELECT count(*) FROM access_events", "authz_decisions": "SELECT count(*) FROM authz_decisions",
                   "users": "SELECT count(*) FROM users", "org_users_risk_sum": "SELECT sum(risk_score) FROM org_users",
                   "audit_md5": "SELECT md5(string_agg(hash, '' ORDER BY seq)) FROM audit_log"}.items():
        after[k] = psql_val(sql)
    rf = subprocess.run([str(ROOT / ".venv-iam" / "Scripts" / "python.exe"), str(Path(__file__).with_name("_risk_fingerprint.py"))],
                        capture_output=True, text=True, timeout=120).stdout.strip()
    for part in rf.split():
        k, v = part.split("=")
        after[k] = v
    before = dict(line.split("=", 1) for line in SNAPSHOT.read_text(encoding="utf-8").replace(" ", "\n").splitlines() if "=" in line)
    rep["isolation"] = {"before": before, "after": after,
                        "unchanged": {k: before.get(k) == after.get(k) for k in before},
                        "all_unchanged": all(before.get(k) == after.get(k) for k in before)}

    out = RES / "phase_b" / "shadow_validation.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rep, indent=2, default=lambda o: o.item() if hasattr(o, "item") else str(o)), encoding="utf-8")
    c, p, m, w, e, iso = (rep["completeness"], rep["parity_live_vs_offline"], rep["label_metrics_from_live_scores"],
                          rep["would_have_done"], rep["existing_soc_alerts"], rep["isolation"])
    print(f"completeness: {c}")
    print(f"parity live vs offline: {p}")
    print(f"live PR-AUC {m['session']['pr_auc']:.4f}, ROC {m['session']['roc_auc']:.3f}, P@1000 {m['session']['p@1000']:.4f}, "
          f"user PR-AUC {m['user_level_max_score']['pr_auc']:.3f}")
    print(f"would-alert {w['would_alert_sessions']} sessions, {w['malicious_among_would_alerts']} malicious "
          f"(random at same volume: {w['random_expected_malicious_at_same_volume']:.1f}); insiders reached "
          f"{w['insider_accounts_with_a_would_alert']}/{w['insider_accounts_in_test_period']}; would restrict "
          f"{w['users_who_would_be_restricted']} users, {w['innocent_users_who_would_be_restricted']} innocent")
    print(f"SOC alerts: {e['test_generated_excluded']} test-generated excluded, {e['genuine']} genuine, "
          f"{e['genuine_with_session_in_test_period']} genuine in test period")
    print(f"isolation (no state changed outside shadow_scores): {iso['all_unchanged']}")
    print(f"-> {out}")


if __name__ == "__main__":
    main()
