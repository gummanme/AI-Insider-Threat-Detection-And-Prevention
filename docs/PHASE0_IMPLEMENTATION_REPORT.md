# Phase 0: what AI-ITDPS actually implements

Read from the code and the stored outputs in this repo (paths relative to the project root). Draft read in full:
`Downloads/journalpaper (1).pdf` (there is no `docs/draft.pdf`).

## 1. Dataset and sessions

* **Release: CERT r4.2.** 1,000 users; the timeline's logon source has 854,859 rows, the exact row count of r4.2 `logon.csv`;
  all 3,463 non-web malicious event IDs of the r4.2 answers are present in the timeline.
* **Raw data:** `CERT_DATASET_PATH` (default `C:\datas`); on this PC the release is at `D:\AI-Insider-Threat-Detection\dataset\r4.2`.
  Sources used: `logon.csv`, `device.csv`, `file.csv`, `email.csv`, `psychometric.csv`, `LDAP/`. **`http.csv` (14.5 GB) is not used**,
  so web activity (3,860 of the 7,323 malicious events in the answers) is invisible to every model.
* **Answers:** `D:\insider_threat\answers.tar.bz2` (also inside `D:\Major Project\12841247.zip`). The r4.2 part
  (`insiders.csv` + 70 per-insider event files) is extracted to `datasets/iam/answers/`.
* **Sessions** (`scripts/build_timeline_notebook.py` §7.2, same logic in `scripts/run_feature_engineering.py` ~l.300):
  per (user, PC), events from `logon.csv` are paired Logon → next Logoff. A second Logon before a Logoff closes the previous session
  at that Logon; a trailing Logon with no Logoff becomes an open session. Every event of any source is attached with `merge_asof`
  (backward on timestamp, by user and PC); events after the matched session's end get no session.
  Result: **470,591 sessions = one per Logon**; 86,340 have no Logoff.
* `session_id` is `uuid4()`: random, so rebuilding the timeline produces different IDs (stored parquet files are the reference).
* After hours = hour < 07 or ≥ 19; weekend = Saturday/Sunday.

## 2. Isolation Forest features (16) — `scripts/run_feature_engineering.py` l.420–495, `scripts/run_isolation_forest.py` l.56

| Feature | Computation (per session) |
|---|---|
| total_events | number of events in the session |
| login_count | Logon events — **always 1** (each session starts with exactly one Logon) |
| logout_count | Logoff events (0 or 1) |
| file_access_count | file events |
| usb_connect_count / usb_disconnect_count | device Connect / Disconnect events |
| email_sent_count | email events |
| after_hours_events | events with hour < 7 or ≥ 19 |
| weekend_events | events on Saturday/Sunday |
| session_duration_minutes | last event time − first event time |
| unique_pcs | distinct PCs — **always 1** (sessions are per user and PC) |
| psych_openness … psych_neuroticism (5) | the user's OCEAN scores from `psychometric.csv`, constant per user |

So **2 of 16 features are constant** and 5 are per-user constants; effectively 9 behavioural features. No scaling.
Model: `IsolationForest(n_estimators=200, contamination=0.02, max_samples='auto', random_state=42)`; score = −`score_samples`;
flag = `predict` (top 2%). Checkpoint `models/isolation_forest.pkl`.

## 3. LSTM autoencoder — `scripts/run_lstm.py`, metrics `reports/lstm_metrics.json`, checkpoint `models/lstm_autoencoder.pt`

* Input per step: event-type token (6 types: logon, logoff, file_access, device_connect, device_disconnect, email_sent) → embedding 16,
  concatenated with **4 numeric inputs: hour/23, day_of_week/6, is_after_hours, is_weekend**. First 50 events kept (`[:50]`).
* Encoder `LSTM(20→64, 1 layer)`; decoder `LSTM(64→64)` fed zero vectors from the encoder state; heads `Linear(64→6)` (event logits) and
  `Linear(64→4)` (numerics).
* Loss = masked mean over valid steps of **cross-entropy (event) + MSE (numerics)**; session score = same per session.
* Hyperparameters (checkpoint metrics): batch 1,024, 10 epochs, Adam 1e-3, seed 42, **random 80/20 session split** (376,472 / 94,119);
  threshold = 95th percentile of *training* errors = 0.307704; all sessions scored. Training 1,585 s on CPU.

## 4. GNN — `scripts/run_gnn.py`, inputs `datasets/processed/gnn_nodes.parquet`, `gnn_edges.parquet`

* **Nodes:** 1,000 users + **1,003 PCs** (the "non-user nodes" are PCs).
* **Edges:** one per (user, PC) pair with any event over the **whole 17-month timeline**: **24,271 pairs**. Made undirected by adding the
  reverse of each edge, giving the 48,542 directed edges the dashboard reports (mean degree 24.2, not 48.5 as the draft guesses).
* **Node features (14):** total_events, total_sessions, unique_pcs_used, email/file/usb counts, 5 OCEAN scores, after_hours_ratio,
  weekend_ratio, unique_users; user-only features are 0 on PCs and vice versa; min–max scaled over all nodes.
* **Model:** graph autoencoder: `SAGEConv(14→32)` + ReLU + `SAGEConv(32→16)`; inner-product edge decoder with negative sampling
  (`RandomLinkSplit`) → BCE; MLP feature decoder 16→32→14 → MSE. Loss = BCE + MSE; 200 epochs, Adam 0.005, seed 42.
* **g(u)** = mean squared feature-reconstruction error of the user node; flag = top 5% of users (threshold 0.020411).

## 5. Fusion — `scripts/run_model_evaluation.py` l.60–90, `scripts/run_fusion_engine.py` l.37–75

* Merge IF and LSTM on `session_id`; **GNN joined on `user`, so every session of a user gets that user's g(u).**
* Normalisation: **min–max over all 470,591 merged sessions** for each model: s̃ = (s − min)/(max − min + 1e-9).
* R(s) = 0.33·IF + 0.33·LSTM + 0.34·GNN.
* **Bands: Low < 0.25 ≤ Medium < 0.50 ≤ High < 0.75 ≤ Critical.** Agreement = sum of the three binary flags.
* A CNN autoencoder (`scripts/run_cnn.py`; Conv1d encoder/decoder on the same sequences, 85/15 split in record order, p95 threshold) is
  scored and stored but **is not part of the fusion** and not in the draft.

## 6. SHAP — `scripts/run_shap_explainability.py`

* `shap.TreeExplainer` on the **Isolation Forest only**; it explains the IF score_samples output (lower = more anomalous), which is why the
  stored "anomalous" contributions are negative.
* No explicit background data: tree-path-dependent explanation using the forest's own training cover.
* Explained sample: top 100 sessions by fused score + 1,900 random sessions (seed 42) = 2,000 sessions × 14 non-constant features
  (`datasets/processed/shap_explanations.parquet`). It cannot explain the LSTM or GNN parts of the fused score.

## 7. GraphRAG — `scripts/run_graphrag.py`, `backend/app/infrastructure/graph_rag/graphrag_adapter.py`

* **No LLM.** For the 20 highest fused sessions it retrieves model scores, the top-3 SHAP features, the user's distinct-PC count and the
  PC's distinct-user count from the parquet files and fills a fixed text template (`generate_nlg`). Output
  `datasets/processed/graphrag_evidence.parquet` (20 rows), `reports/graphrag_explanations.json`. "GraphRAG" overstates it: it is
  template-based retrieval of graph statistics.

## 8. SOC console, IAM and prevention (built in this project since the draft)

| Item | Status |
|---|---|
| IAM/prevention backend (FastAPI, PostgreSQL, Redis) | `backend/app/{domain,application,infrastructure,presentation}/iam/`, docs `docs/IAM*.md` |
| Risk-adaptive login (new country, impossible travel, new device, off-hours, user risk → allow / MFA / hold / deny), TOTP MFA, revocable sessions | implemented and tested |
| RBAC + ABAC authorisation, just-in-time roles, cross-department holds | implemented and tested |
| YAML policy engine (risk tiers + six threat playbooks), rate limit, two-person rule, no self-action, undo | implemented and tested |
| Hash-chained audit log + PostgreSQL append-only trigger | tamper detection and trigger verified on PostgreSQL 16 |
| SOC console (`dashboard/soc.html`, React sidebar entry) | live over WebSocket; the "Demo mode: backend not reachable" state in the draft no longer applies |
| Identity dataset in PostgreSQL (login history, devices, connections) | 854,859 CERT logon/logoff events loaded |
| Employee workspace (separate app, `../employee_portal`) | signs in through IAM, checks every sensitive action, reports DLP alerts |
| Automated tests | **136 IAM tests** (backend total 167) and **28 portal tests**, passing |
| End-to-end runs | Docker stack (PostgreSQL 16 + Redis 7 + backend), CERT replay, and portal flows run manually: alert → automatic block → "Blocked by Security"; hold → analyst approval; session termination → user signed out; all with audit entries |
| Enforcement targets | **only a mock adapter** (state in PostgreSQL/Redis). Keycloak / Azure AD / EDR / proxy adapters are stubs |

What can be claimed: an automated response layer that enforces decisions inside its own identity service and a client application,
verified end to end with audit logs in a test deployment. What cannot: prevention against a real identity provider, endpoint or network
device. The live end-to-end runs above were manual; Phase 2 should turn them into a scripted test that writes a results file.

Two caveats for the paper: the replay's alert threat types come from a heuristic mapping (`backend/app/infrastructure/iam/alert_adapter.py`),
and locations/IPs are simulated (CERT has none).

## 9. Leakage check

| Component | Trained on | Scored on | Verdict |
|---|---|---|---|
| Isolation Forest | all 470,591 sessions | the same sessions | transductive; includes future and insider sessions |
| LSTM-AE | random 80% of sessions (all months, all users) | all sessions | random split; future and insider sessions in training |
| CNN-AE | first 85% of records (file order) | all sessions | not time-ordered |
| GNN | graph and node features aggregated over the whole period | all users | uses future behaviour |
| Fusion | min–max with global min/max | all sessions | uses future score ranges |
| Labels | never used in training | — | no label leakage |

The models are unsupervised and never saw labels, but **none was trained on earlier data and tested on later data**. For a time-ordered
evaluation all four detectors and the fusion normalisation must be retrained.

## 10. Other things the paper must correct

* Draft says ground truth is unavailable; r4.2 answers exist (Section 1). First evaluation of the stored scores:
  `docs/MODEL_EVALUATION_CERT_LABELS.md` (fused High band contains 0 of 621 malicious sessions; GNN session ROC-AUC 0.44).
* Draft's mean degree 48.5 assumes 48,542 undirected edges; the graph has 24,271 user–PC pairs.
* Draft lists 16 features as informative; 2 are constant.
* "GraphRAG" uses no language model.

## Needed for Phase 2

* No Python environment on this PC currently has scikit-learn, PyTorch, PyTorch Geometric or SHAP; they must be installed
  (GPU available: NVIDIA RTX 3050 Ti Laptop; CPU: Intel i7-11800H, 16 threads; 15.7 GB RAM).
* Rebuilding sessions gives new random IDs; Phase 2 should use deterministic session IDs.
