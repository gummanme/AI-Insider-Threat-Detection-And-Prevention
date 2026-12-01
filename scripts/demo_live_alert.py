r"""Live demonstration: deliver ONE real model detection to the running system, end to end.

    python scripts/demo_live_alert.py                    # top session with full SHAP + GraphRAG evidence
    python scripts/demo_live_alert.py --insider          # top HIGH session of a CERT-labelled insider
    python scripts/demo_live_alert.py --user AJF0370     # highest-risk session of this user
    python scripts/demo_live_alert.py --dry-run          # show what would be sent; send nothing

What it does (nothing is invented):
  * Picks a session that the trained models already scored (datasets/processed/final_risk_scores.parquet), with
    its real features and SHAP values, and converts it with the same AlertAdapter the CERT replay uses.
  * Sends it to POST /api/v1/soc/ingest/alert with the service key from .env (never printed). The backend then
    stores the alert, updates the employee's rolling risk, runs the response policy (automated prevention through
    the mock enforcement adapter), groups it into an incident and pushes it to the SOC console over the WebSocket.
  * Only the delivery time is "now" (so the console shows it as a new alert); the score is the model's own output.

It is a genuine alert: it appears in the console, counts in the dashboard numbers, and the response policy really runs
(through the mock enforcement adapter). To revert it afterwards, use "Mark false positive" in the alert drawer: it
undoes the automatic actions. Use --dry-run to preview without sending anything.
"""
from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402
import pandas as pd  # noqa: E402
import pyarrow.parquet as pq  # noqa: E402

from backend.app.infrastructure.iam.alert_adapter import fusion_to_alert  # noqa: E402

PROC = ROOT / "datasets" / "processed"


def env_value(name: str) -> str:
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip()
    sys.exit(f"{name} is not set in .env")


def _insiders() -> set[str]:
    answers = ROOT / "datasets" / "iam" / "answers" / "insiders.csv"
    if not answers.exists():
        return set()
    a = pd.read_csv(answers, dtype=str)
    return set(a.loc[a["dataset"].astype(str).str.startswith("4.2"), "user"]) if "dataset" in a.columns else set(a["user"])


def pick_session(user: str | None, insider: bool) -> tuple[pd.Series, str]:
    """Default: the highest-risk session that has the full evidence (SHAP + GraphRAG). --insider: the highest-risk
    HIGH session of a CERT-labelled insider. --user: that employee's highest-risk session. Sessions with SHAP
    values are preferred in every case, so the console can show the explanation."""
    fus = pq.read_table(PROC / "final_risk_scores.parquet").to_pandas()
    shap_ids = set(pq.read_table(PROC / "shap_explanations.parquet", columns=["session_id"]).to_pandas()["session_id"])
    graph_ids = set(pq.read_table(PROC / "graphrag_evidence.parquet", columns=["session_id"]).to_pandas()["session_id"])
    if user:
        cand, why = fus[fus["user"] == user], f"highest-risk session of {user}"
        if cand.empty:
            sys.exit(f"No scored sessions for user {user}")
    elif insider:
        cand = fus[fus["user"].isin(_insiders()) & (fus["risk_category"] == "HIGH")]
        why = "highest-risk HIGH session of a CERT-labelled insider (ground truth)"
        if cand.empty:
            sys.exit("No HIGH session of a labelled insider found")
    else:
        cand = fus[fus["session_id"].isin(graph_ids & shap_ids)]
        why = "highest-risk session with full SHAP + GraphRAG evidence (not necessarily a labelled insider)"
        if cand.empty:
            cand = fus[fus["risk_category"] == "HIGH"]
    cand = cand.assign(_shap=cand["session_id"].isin(shap_ids))
    return cand.sort_values(["_shap", "final_risk_score"], ascending=[False, False]).iloc[0], why


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--user", default=None, help="employee id: replay that employee's highest-risk session")
    ap.add_argument("--insider", action="store_true", help="replay a CERT-labelled insider's top HIGH session")
    ap.add_argument("--dry-run", action="store_true", help="print the alert that would be sent; send nothing")
    args = ap.parse_args()

    row, why = pick_session(args.user, args.insider)
    sid = row["session_id"]
    feats = pq.read_table(PROC / "isolation_forest_features.parquet", filters=[("session_id", "=", sid)]).to_pandas()
    shap = pq.read_table(PROC / "shap_explanations.parquet", filters=[("session_id", "=", sid)]).to_pandas()
    shap = shap.assign(a=shap["shap_value"].abs()).sort_values("a", ascending=False).to_dict("records")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    alert = fusion_to_alert(row.to_dict(), feats.iloc[0].to_dict() if len(feats) else {}, shap, timestamp=now)
    alert["alert_id"] = f"live-{sid}-{int(time.time())}"          # unique per delivery (idempotency key)
    alert["features"]["source_session_id"] = sid

    print(f"Selected: {why}")
    print(f"Session {sid}  user {row['user']}  PC {row['pc']}")
    print(f"Fusion risk {row['final_risk_score']:.3f} ({row['risk_category']}), base models agreeing: "
          f"{int(row['flag_count'])}/3  ->  alert score {alert['risk_score']}, severity {alert['severity']}")
    print(f"Threat: {alert['threat_type']}")
    for ind in alert["indicators"]:
        print("  -", ind)

    if args.dry_run:
        print("\n--dry-run: nothing was sent.")
        return
    r = httpx.post(args.api + "/api/v1/soc/ingest/alert", json=alert, timeout=60,
                   headers={"X-Service-Key": env_value("SERVICE_API_KEY")})
    if r.status_code != 200:
        sys.exit(f"Ingestion failed: HTTP {r.status_code} {r.text[:300]}")
    out = r.json()
    a = out.get("alert", out)
    if out.get("duplicate"):
        sys.exit(f"Already ingested as alert #{a.get('id')} (duplicate delivery ignored)")
    print(f"\nIngested as SOC alert #{a.get('id')}")
    print(f"  employee rolling risk now {out.get('user_risk')}  ->  response tier '{out.get('tier')}'")
    for act in out.get("actions", []) or []:
        print(f"  prevention: {act.get('text') or act.get('action')}  [{act.get('status')}]")
    if out.get("incident_id") or out.get("incident"):
        print(f"  incident: #{out.get('incident_id') or (out.get('incident') or {}).get('id')}")
    print("\nOpen the SOC console (http://localhost:8000/soc): the alert arrives live; open it for the evidence,"
          " the response taken and the incident.")


if __name__ == "__main__":
    main()
