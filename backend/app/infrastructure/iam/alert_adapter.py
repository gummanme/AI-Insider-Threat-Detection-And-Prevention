"""Maps the existing detection pipeline's output to the IAM alert contract.

The trained models (Isolation Forest, LSTM, GNN, CNN + fusion) score *sessions*; they do not emit a
`threat_type`, a 0-100 score or a severity. This adapter derives them in one documented place:

* risk_score : fusion `final_risk_score` (0-1) mapped piecewise-linearly so that the fusion engine's own
               category bands become the policy tiers:  LOW<0.25 -> 0-39, MEDIUM<0.50 -> 40-69,
               HIGH>=0.50 -> 70-100.
* severity   : the fusion `risk_category`; HIGH with all three base models agreeing is promoted to critical.
* threat_type: chosen from the session's behaviour (file/USB/after-hours/PC counts) with the dominant
               flagging model as the fallback. This is a heuristic labelling of *what kind* of
               anomaly was scored; it does not change the score.

Everything is pure so it can be unit-tested and re-used by a Redis/Kafka consumer.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

THREAT_BULK = "Bulk file download before resignation"
THREAT_CLOUD = "Unusual data upload to personal cloud"
THREAT_PRIV = "Privilege escalation attempt"
THREAT_AFTER_HOURS = "After-hours database access"
THREAT_FAILED_SHARE = "Repeated failed access to restricted share"
THREAT_AGENT = "Disabled endpoint agent"

MIN_ALERT_RISK = 40.0      # LOW sessions are not alerts


def risk_to_100(final_risk: float) -> float:
    """Piecewise-linear calibration aligned with the fusion bands (0.25 / 0.50)."""
    f = max(0.0, float(final_risk))
    if f < 0.25:
        return round(f / 0.25 * 39.0, 1)
    if f < 0.50:
        return round(40.0 + (f - 0.25) / 0.25 * 29.0, 1)
    return round(min(100.0, 70.0 + (f - 0.50) / 0.20 * 30.0), 1)


def severity_for(risk_category: str, flag_count: int) -> str:
    cat = (risk_category or "LOW").upper()
    if cat == "HIGH":
        return "critical" if flag_count >= 3 else "high"
    if cat == "CRITICAL":
        return "critical"
    return {"MEDIUM": "medium"}.get(cat, "low")


def classify_threat(feat: Mapping[str, Any], flags: Mapping[str, bool]) -> str:
    files = float(feat.get("file_access_count", 0) or 0)
    usb = float(feat.get("usb_connect_count", 0) or 0)
    total = max(float(feat.get("total_events", 0) or 0), 1.0)
    after = float(feat.get("after_hours_events", 0) or 0) + float(feat.get("weekend_events", 0) or 0)
    pcs = float(feat.get("unique_pcs", 1) or 1)

    if usb >= 1 and files >= 10:
        return THREAT_BULK
    if pcs >= 2 and flags.get("gnn"):
        return THREAT_PRIV
    if after / total >= 0.5:
        return THREAT_AFTER_HOURS
    if files >= 10:
        return THREAT_BULK
    if usb >= 1:
        return THREAT_CLOUD            # removable/unsanctioned data movement without bulk file access
    if flags.get("gnn"):
        return THREAT_PRIV
    if flags.get("lstm"):
        return THREAT_AFTER_HOURS
    return THREAT_FAILED_SHARE


def _indicators(row: Mapping[str, Any], feat: Mapping[str, Any], shap: Sequence[Mapping[str, Any]]) -> list[str]:
    out = []
    names = [n for n, k in (("Isolation Forest", "if_flag"), ("LSTM", "lstm_flag"), ("GNN", "gnn_flag"),
                            ("CNN", "cnn_anomaly_prediction")) if int(row.get(k, 0) or 0)]
    out.append(f"Flagged by {', '.join(names) or 'fusion score only'}; fusion risk "
               f"{float(row['final_risk_score']):.2f} ({row.get('risk_category', '')})")
    bits = []
    if feat.get("file_access_count"):
        bits.append(f"{int(feat['file_access_count'])} file accesses")
    if feat.get("usb_connect_count"):
        bits.append(f"{int(feat['usb_connect_count'])} USB connections")
    if int(feat.get("unique_pcs", 1) or 1) > 1:
        bits.append(f"{int(feat['unique_pcs'])} different PCs")
    if feat.get("after_hours_events"):
        bits.append(f"{int(feat['after_hours_events'])} of {int(feat.get('total_events', 0))} events after hours")
    if bits:
        out.append("Session: " + ", ".join(bits))
    for s in list(shap)[:3]:
        if str(s.get("contribution_direction", "")).lower().startswith("anom"):
            out.append(f"Top feature: {s['feature']} = {float(s['feature_value']):g}")
    return out


def fusion_to_alert(row: Mapping[str, Any], feat: Mapping[str, Any] | None = None,
                    shap: Sequence[Mapping[str, Any]] = (), *, timestamp: str | None = None,
                    location: str = "", source_ip: str = "") -> dict[str, Any]:
    """`row` is a final_risk_scores record, `feat` the matching isolation_forest_features record."""
    feat = dict(feat or {})
    risk = risk_to_100(row["final_risk_score"])
    flags = {"if": bool(row.get("if_flag")), "lstm": bool(row.get("lstm_flag")), "gnn": bool(row.get("gnn_flag"))}
    flag_count = int(row.get("flag_count", sum(flags.values())) or 0)
    return {
        "alert_id": str(row["session_id"]),
        "user": row["user"],
        "threat_type": classify_threat(feat, flags),
        "severity": severity_for(row.get("risk_category", "LOW"), flag_count),
        "risk_score": risk,
        "timestamp": timestamp,
        "source_ip": source_ip,
        "device": row.get("pc", ""),
        "location": location,
        "indicators": _indicators(row, feat, shap),
        "model": f"IF+LSTM+GNN+CNN fusion ({flag_count}/3 base models agree)",
        "confidence": None,
        "features": {
            "scores": {k: (float(row[k]) if row.get(k) is not None else None) for k in
                       ("if_score_norm", "lstm_score_norm", "gnn_score_norm", "cnn_score_norm", "final_risk_score")},
            "flags": flags,
            "session": {k: (float(v) if v is not None else None) for k, v in feat.items()
                        if k not in ("session_id", "user", "pc") and not str(k).startswith("psych_")},
            "psych": {k[6:]: float(v) for k, v in feat.items() if str(k).startswith("psych_")},
        },
    }
