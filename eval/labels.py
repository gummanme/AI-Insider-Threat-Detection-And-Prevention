"""Phase 1: ground-truth labels from the CERT r4.2 answers.

Session label = 1 if the session contains any event listed in the insider event files.
User label    = 1 if the user is a listed r4.2 insider.
Outputs: results/labels/session_labels.parquet, results/labels_summary.json

    python eval/labels.py
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ANS, PROC, RES, CUTOFF, save_json, timeline  # noqa: E402


def main() -> None:
    ins = pd.read_csv(ANS / "insiders.csv", dtype=str)
    ins = ins[ins["dataset"] == "4.2"].copy()
    ins["scenario"] = ins["scenario"].astype(int)
    for c in ("start", "end"):
        ins[c] = pd.to_datetime(ins[c], format="%m/%d/%Y %H:%M:%S")

    # malicious events: id -> (scenario, insider, source, timestamp)
    rows = []
    for f in sorted(ANS.glob("r4.2-*.csv")):
        sc, insider = int(f.name.split("-")[1]), f.stem.split("-")[-1]
        for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
            p = line.split(",", 5)
            if len(p) >= 5:
                rows.append({"event_id": p[1].strip(), "source": p[0], "ts": pd.to_datetime(p[2], format="%m/%d/%Y %H:%M:%S"),
                             "account": p[3], "insider": insider, "scenario": sc})
    mal = pd.DataFrame(rows).drop_duplicates("event_id")

    tl = timeline(["event_id", "session_id", "user", "pc", "timestamp"])
    sess = tl.dropna(subset=["session_id"]).groupby("session_id").agg(
        user=("user", "first"), pc=("pc", "first"), start=("timestamp", "min"), end=("timestamp", "max"),
        n_events=("event_id", "size")).reset_index()
    hit = tl.merge(mal[["event_id", "scenario", "insider", "ts"]], on="event_id", how="inner")
    in_session = hit.dropna(subset=["session_id"])
    per_sess = in_session.groupby("session_id").agg(mal_scenario=("scenario", "max"), mal_insider=("insider", "first"),
                                                      mal_events=("event_id", "size"), first_mal_ts=("ts", "min"))
    sess = sess.merge(per_sess, on="session_id", how="left")
    sess["y"] = sess["mal_scenario"].notna().astype(np.int8)
    sess["mal_scenario"] = sess["mal_scenario"].fillna(0).astype(np.int8)
    sess["mal_events"] = sess["mal_events"].fillna(0).astype(np.int32)

    user_sc = ins.set_index("user")["scenario"]
    sess["user_scenario"] = sess["user"].map(user_sc).fillna(0).astype(np.int8)     # 0 = not an insider
    sess["y_user"] = (sess["user_scenario"] > 0).astype(np.int8)
    st, en = sess["user"].map(ins.set_index("user")["start"]), sess["user"].map(ins.set_index("user")["end"])
    sess["y_window"] = ((sess["y_user"] == 1) & (sess["end"] >= st.dt.normalize())
                        & (sess["start"] <= en + pd.Timedelta(days=1))).astype(np.int8)

    order = ["session_id", "user", "pc", "start", "end", "n_events", "y", "mal_scenario", "mal_insider", "mal_events",
             "first_mal_ts", "user_scenario", "y_user", "y_window"]
    out = RES / "labels"
    out.mkdir(parents=True, exist_ok=True)
    sess[order].to_parquet(out / "session_labels.parquet", index=False)

    # ---------------------------------------------------------------- summary
    by_src = mal.groupby(["scenario", "source"]).size().unstack(fill_value=0)
    found = mal["event_id"].isin(set(tl["event_id"]))
    monthly = sess.assign(month=sess["start"].dt.to_period("M").astype(str)).groupby("month").agg(
        sessions=("y", "size"), malicious=("y", "sum"))
    summary = {
        "release": "CERT r4.2",
        "sessions": int(len(sess)),
        "malicious_sessions": int(sess["y"].sum()),
        "malicious_share": float(sess["y"].mean()),
        "insider_users": int(ins["user"].nunique()),
        "accounts_with_malicious_sessions": int(sess.loc[sess["y"] == 1, "user"].nunique()),
        "impersonated_accounts": sorted(set(sess.loc[(sess["y"] == 1) & (sess["y_user"] == 0), "user"])),
        "malicious_events_listed": int(len(mal)),
        "malicious_events_in_timeline": int(found.sum()),
        "malicious_events_by_source": {f"scenario_{k}": v for k, v in by_src.to_dict(orient="index").items()},
        "malicious_events_outside_sessions": int(hit["session_id"].isna().sum()),
        "per_scenario": {
            int(sc): {"insiders": int((ins["scenario"] == sc).sum()),
                      "malicious_sessions": int((sess["mal_scenario"] == sc).sum()),
                      "insiders_with_malicious_sessions": int(sess.loc[sess["mal_scenario"] == sc, "mal_insider"].nunique()),
                      "window_sessions": int(((sess["y_window"] == 1) & (sess["user_scenario"] == sc)).sum())}
            for sc in (1, 2, 3)},
        "window_labelled_sessions": int(sess["y_window"].sum()),
        "cutoff": str(CUTOFF.date()),
        "train_sessions": int((sess["start"] < CUTOFF).sum()),
        "test_sessions": int((sess["start"] >= CUTOFF).sum()),
        "train_malicious": int(sess.loc[sess["start"] < CUTOFF, "y"].sum()),
        "test_malicious": int(sess.loc[sess["start"] >= CUTOFF, "y"].sum()),
        "test_insiders": int(sess.loc[(sess["start"] >= CUTOFF) & (sess["y"] == 1), "mal_insider"].nunique()),
        "test_per_scenario": {int(sc): int(((sess["start"] >= CUTOFF) & (sess["mal_scenario"] == sc)).sum()) for sc in (1, 2, 3)},
        "monthly": monthly.reset_index().to_dict(orient="records"),
    }
    save_json("labels_summary.json", summary)
    print({k: v for k, v in summary.items() if k not in ("monthly", "malicious_events_by_source")})
    print(monthly.to_string())


if __name__ == "__main__":
    main()
