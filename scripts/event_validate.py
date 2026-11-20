"""Phase C validation (read-only): sessions built ONLINE from raw events vs the evaluated offline sessions.

    .venv-eval/Scripts/python scripts/event_validate.py

Joins shadow rows with source 'event_replay' (built by the backend from raw events) to the rows with source
'cert_replay' (offline-built sessions, Phase B) on (user, device, session start), then checks scores, risks and
would-alert decisions are identical, and repeats the isolation check (no alert, action, restriction, audit, access,
account or Redis-risk change). Writes results/phase_c/event_validation.json.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from shadow_validate import SNAPSHOT, VERSION, psql_csv, psql_val  # noqa: E402

import subprocess  # noqa: E402


def main() -> None:
    cols = "user_id, device_id, session_start, session_end, score, risk, would_alert, would_tier, source"
    df = psql_csv(f"SELECT {cols} FROM shadow_scores WHERE model_version = '{VERSION}' "
                  f"AND source IN ('cert_replay', 'event_replay')")
    off = df[df["source"] == "cert_replay"].drop(columns="source")
    on = df[df["source"] == "event_replay"].drop(columns="source")
    m = off.merge(on, on=["user_id", "device_id", "session_start"], how="outer", suffixes=("_off", "_on"), indicator=True)
    both = m[m["_merge"] == "both"]
    rep = {
        "model_version": VERSION,
        "offline_sessions": int(len(off)), "online_sessions": int(len(on)),
        "matched": int(len(both)), "only_offline": int((m["_merge"] == "left_only").sum()),
        "only_online": int((m["_merge"] == "right_only").sum()),
        "score_max_abs_diff": float(np.abs(both["score_off"] - both["score_on"]).max()),
        "risk_max_abs_diff": float(np.abs(both["risk_off"] - both["risk_on"]).max()),
        "would_alert_disagreements": int((both["would_alert_off"].astype(str) != both["would_alert_on"].astype(str)).sum()),
        "tier_disagreements": int((both["would_tier_off"] != both["would_tier_on"]).sum()),
        "online_would_alert": int(on["would_alert"].astype(str).str.lower().isin(["t", "true", "1"]).sum()),
    }
    after = {k: psql_val(sql) for k, sql in {
        "soc_alerts": "SELECT count(*) FROM soc_alerts", "enforcement_actions": "SELECT count(*) FROM enforcement_actions",
        "user_restrictions": "SELECT count(*) FROM user_restrictions", "audit_log": "SELECT count(*) FROM audit_log",
        "access_events": "SELECT count(*) FROM access_events", "authz_decisions": "SELECT count(*) FROM authz_decisions",
        "users": "SELECT count(*) FROM users", "org_users_risk_sum": "SELECT sum(risk_score) FROM org_users",
        "audit_md5": "SELECT md5(string_agg(hash, '' ORDER BY seq)) FROM audit_log"}.items()}
    rf = subprocess.run([str(ROOT / ".venv-iam" / "Scripts" / "python.exe"), str(Path(__file__).with_name("_risk_fingerprint.py"))],
                        capture_output=True, text=True, timeout=120).stdout.strip()
    after.update(dict(p.split("=") for p in rf.split()))
    before = dict(line.split("=", 1) for line in SNAPSHOT.read_text(encoding="utf-8").replace(" ", "\n").splitlines() if "=" in line)
    rep["isolation"] = {"after": after, "all_unchanged": all(before.get(k) == after.get(k) for k in before),
                        "changed": {k: [before.get(k), after.get(k)] for k in before if before.get(k) != after.get(k)}}
    out = ROOT / "results" / "phase_c" / "event_validation.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in rep.items() if k != "isolation"}, indent=2))
    print("isolation all unchanged:", rep["isolation"]["all_unchanged"], rep["isolation"]["changed"])


if __name__ == "__main__":
    main()
