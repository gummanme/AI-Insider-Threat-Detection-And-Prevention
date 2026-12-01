+
-+AI-ITDPS technical audit (20 November 2026)

Evidence-based audit of the code as it is on disk and of the running Docker stack. Every finding is marked by how
it was established:

* **[RUN]**: I executed it on this machine today and saw the result.
* **[CODE]**: I read it in the source but did not exercise it.
* **[DATA]**: I read it from a stored artefact (parquet or JSON).
* **[NOT VERIFIED]**: I could not establish it; the line says what verification would need.

## How the audit was done

* **Code read:** the backend IAM, alert, risk, policy, enforcement, authentication and authorisation code, the
  API routers, configuration, Docker Compose, the response and authz policies, the original model scripts, the
  evaluation scripts, the SOC console, the React app and the employee portal.
* **Tests run:**
  * Backend: `pytest backend/tests` gave **170 passed** (SQLite and fakeredis).
  * Employee portal: `pytest tests` gave **28 passed**.
  * React app: `tsc --noEmit` reported **0 type errors**.
* **Live stack:** Docker had stopped, so I started Docker Desktop. All four containers came up healthy.
  * `eval/soc_e2e.py` passed **19/19** checks.
  * An extra probe script ran 19 checks: authentication rejection, restriction persistence across a backend
    restart, caller-supplied context and undo.
  * Outputs: `results/audit_2026-11-20/`.
* **Results check:** I recomputed the Isolation Forest time-ordered PR-AUC directly from
  `results/scores/time/if/seed*.parquet` and the labels. It came out at 0.0070 (sd 0.0004), ROC 0.857, 241
  positives among 171,043 test sessions, with test sessions starting at the 2010-11-01 cutoff. This matches the
  paper macros (`\TIFPR` = 0.0070).

**What I changed while auditing** (no source file was edited):

1. **`results/soc_e2e.json` was overwritten and then restored.** The end-to-end script writes its output there and
   replaced the file the paper uses. I restored the original byte-for-byte from `AI_ITDPS_Research_Evidence.zip`
   (checked with `cmp`) and moved today's run to `results/audit_2026-11-20/soc_e2e_rerun.json`.
2. **The demo database gained 3 test alerts:** 2 tagged `soc_e2e` and 1 tagged `audit_probe`. Every enforcement
   action they triggered was undone. The rolling risk for the test employees stays raised (see finding R4).
3. **The backend container was restarted once** (`docker restart insider_backend`) for the persistence test.
4. **New files:** this report and the `results/audit_2026-11-20/` folder.

The pasted brief was cut off partway through Phase 7 (Response Center, at "Can analysts undo"). This report covers
Phases 1 to 7. Phases after that were not in the message.

---

## Phase 1: architecture

### Components that actually exist

| Layer | What is there | Status |
|---|---|---|
| Original detection pipeline | `scripts/run_feature_engineering.py`, `run_isolation_forest.py`, `run_lstm.py`, `run_gnn.py`, `run_cnn.py`, `run_fusion_engine.py`, `run_shap_explainability.py`, `run_graphrag.py`, plus notebooks 01–10 | Offline batch scripts. Output is `datasets/processed/*.parquet` and `reports/*.json/png`. **[DATA]** |
| Evaluation pipeline (paper) | `eval/run_experiments.py`, `analyze.py`, `policy_replay.py`, `soc_latency.py`, `soc_e2e.py`, `make_paper_assets.py` | Offline. Output is `results/`, `paper/generated/` and `paper/figures/`. **[RUN]** for e2e, **[DATA]** for the rest. |
| Backend API | FastAPI `backend/app/main.py`, clean-architecture packages | Running in Docker. **[RUN]** |
| Legacy detection API | `/api/v1/auth/*` (own `users` table), `/api/v1/threats`, `/api/v1/alerts`, `/api/v1/analytics` | Read-only views over `final_risk_scores.parquet` and `reports/*.json`. **[CODE]** |
| IAM and prevention layer | `/api/v1/iam/*` (employee login, MFA, sessions, authz), `/api/v1/soc/*` (alerts, actions, approvals, audit, policy, WebSocket), `/api/alerts`, `/api/activity` | Running and exercised. **[RUN]** |
| PostgreSQL 16 | Alembic migrations 0001–0003. Tables include `soc_alerts`, `enforcement_actions`, `user_restrictions`, `audit_log` (append-only trigger), `org_users`, `user_baselines`, `devices`, `access_events`, `authz_decisions` and `soc_operators` | Running. **[RUN]** |
| Redis 7 (AOF on) | Sessions, rolling risk, rate limiter, pending-approval queue, pub/sub event bus, MFA challenges | Running; survived the restart test. **[RUN]** |
| SOC console | `dashboard/soc.html` served at `/soc`, REST plus WebSocket | Live data. **[CODE]** and backed by the API **[RUN]** |
| Legacy dashboard | `dashboard/index.html` at `/` | Static page of the `reports/*.png` charts. **[CODE]** |
| React app | `frontend/`: Login, ModelAnalytics, SocConsole (an iframe of `/soc`) | Type-checks. Several pages are empty files. **[RUN]** for tsc |
| Employee portal | Sibling folder `employee_portal/`: separate FastAPI app with SQLite `portal.db`; calls the IAM API as the policy enforcement point | Tests pass. **[RUN]** |
| Background jobs | In-process sweeper every 5 s (expires logins, pending actions, JIT roles, timed locks). An optional Redis-stream alert consumer is **off** (`ALERT_STREAM_ENABLED=false`) | **[CODE]** |
| External integrations | Keycloak, Azure AD, EDR and proxy adapters | **Stubs** that raise `NotImplementedError`. The deployment uses the `mock` adapter. **[CODE]** |

### Data flow (what really happens)

```mermaid
flowchart LR
  subgraph Offline["Offline, run by hand"]
    CERT["CERT r4.2 CSVs<br/>logon, device, file, email<br/>(http NOT used)"] --> FE["run_feature_engineering.py<br/>master_timeline, 16 features"]
    FE --> M1["IF / LSTM / GNN / CNN scripts<br/>fit + score ALL sessions"]
    M1 --> FUS["run_fusion_engine.py<br/>0.33 IF + 0.33 LSTM + 0.34 GNN"]
    FUS --> PQ[("final_risk_scores.parquet<br/>470,591 rows")]
    FE --> EV["eval/ pipeline<br/>time-ordered + user-disjoint"]
    EV --> RES[("results/ -> paper/generated")]
  end
  PQ --> LEG["Legacy API /api/v1/threats, /alerts"]
  PQ --> RPL["scripts/replay_cert_stream.py<br/>alert_adapter: risk_to_100, threat_type heuristic"]
  RPL -->|"POST /soc/ingest/alert<br/>X-Service-Key"| ING["IngestService"]
  RPL -->|"POST /iam/auth/login, /iam/authz/check"| IAM
  ING --> RISK["RiskScorer<br/>decay 24 h, carry-over 0.25<br/>(Redis)"]
  RISK --> POL["PolicyEngine<br/>tiers + playbooks"]
  POL --> ENF["EnforcementService<br/>rate limit, two-person,<br/>staged suspension"]
  ENF --> MOCK["MockAdapter<br/>restrictions in Postgres,<br/>sessions in Redis"]
  ENF --> AUD[("audit_log<br/>hash chain + trigger")]
  ENF --> BUS["Redis pub/sub"] --> SOC["SOC console /soc<br/>WebSocket + polling"]
  SOC -->|"approve / reject / undo / FP"| ENF
  PORTAL["Employee portal"] -->|"login + authz/check per action"| IAM["IamAuthService + AuthzService"]
  MOCK --> IAM
  ENF -.->|"stubs only"| EXT["Keycloak / Azure AD / EDR / proxy"]
```

### Duplicates, disconnected modules and inconsistencies

1. **Three separate authentication systems share one `SECRET_KEY`.**
   * The three systems:
     * The legacy `users` table, with tokens tagged `type: access`.
     * IAM employees, with `typ: iam_access` plus a Redis session.
     * SOC operators, with `typ: soc_access`.
   * The tokens are kept apart only by these type claims. I checked this live: a SOC token is refused by
     `/api/v1/alerts` and an employee token is refused by `/api/v1/soc/alerts`. **[RUN]**
2. **There are two unconnected alert stores.**
   * The legacy `/api/v1/alerts` reads the parquet directly.
   * The SOC uses the `soc_alerts` table.
   * Actions in the SOC never show up in the legacy API, and the reverse is also true. **[CODE]**
3. **31 source files are empty.** All are 0 bytes (`__init__.py` files not counted). **[RUN]**
   * Backend (15):
     * `infrastructure/ml/{pipeline,lstm_model,gnn_model,cnn_model}.py`
     * `infrastructure/graph_rag/graphrag_adapter.py`
     * `api/v1/graph.py`
     * `use_cases/detect_threat.py`, `use_cases/query_graph.py`
     * the `threat_detector` and `graph_service` interfaces
     * two database repositories
     * three exception and model files
   * Frontend (16):
     * `pages/Dashboard.tsx`, `Alerts.tsx`, `GraphRAG.tsx`
     * `AlertList`, `ThreatTimeline`, `GraphVisualizer`
     * `ThreatContext`, `useAuth`, `useThreats`
     * the `auth` and `threats` services
     * `formatters`
     * three common components
     * `App.test.tsx`
4. **The backend never loads a trained model.** No file in `backend/app` imports torch, sklearn or joblib, or opens
   `models/*.pt` or `models/*.pkl`. **[RUN]** (grep)
5. **There are four browser UIs with overlapping scope:** `index.html`, `soc.html`, the React app and the employee
   portal. `soc_dashboard_original.html` is kept but is not served. **[CODE]**
6. **The Docker configuration is a development setup:** `uvicorn --reload`, bind-mounted source and the Vite dev
   server. **[CODE]**

---

## Phase 2: detection engine

There are **two model pipelines**, and they must not be mixed up:

* **The original pipeline (`scripts/`)** produced `final_risk_scores.parquet`. That file is what the live system
  and the legacy API use.
* **The evaluation pipeline (`eval/`)** produced every number in the paper.

### Per model

| Model | Implemented | Trained artefact | Live inference in the app | Features | Train vs inference consistency | Connected to risk scoring | Meaningful results |
|---|---|---|---|---|---|---|---|
| Isolation Forest | Yes | `models/isolation_forest.pkl` (632 KB) | **No**: scores are precomputed | 16 session features (+ psychometrics in the original run) | Original: fit and scored on **all** 470,591 sessions (in-sample). Eval: train-only fit, time split | Yes, 0.33 of the fusion | Best detector. Eval PR-AUC **0.0070** vs 0.0015 chance (recomputed **[RUN]**). The original run's PR-AUC is 0.0060 **[DATA]** |
| LSTM autoencoder | Yes | `lstm_autoencoder.pt` | No | Event-type and time sequences per session | Original: **random** 80/20 split across time, so training sees the future. Eval: time-ordered | Yes, 0.33 | **At chance**: eval PR-AUC 0.0014, ROC 0.512 |
| CNN autoencoder | Yes | `cnn_model.pt` | No | Same sequences | Original: 85/15 split | **No**: not in the fusion weights, although every alert's model string says "IF+LSTM+GNN+CNN fusion" **[RUN]** | Eval 0.0046 |
| GraphSAGE GAE | Yes | `gnn_model.pt` | No | User–PC graph with node features | **Original: one all-time graph, one score per user, copied to every session of that user** (verified: at most 1 distinct GNN score per user **[RUN]**). This uses future events. Eval: weekly causal graphs | Yes, 0.34 | Weak: eval 0.0021. Original run ROC 0.44 (below chance) **[DATA]** |
| Fusion | Yes | n/a | Precomputed | Normalised IF/LSTM/GNN | Fixed bands 0.25/0.50/0.75, not calibrated. **CRITICAL can never occur** (maximum fused score 0.690 **[RUN]**) | Drives `risk_to_100` | **Worse than IF alone**: eval 0.0054 vs 0.0070. Original fusion: PR-AUC 0.0030, and **none of the 1,190 HIGH sessions is malicious** (P@1190 = 0) **[DATA]** |
| LOF, OC-SVM, dense AE | Yes, eval only | Not saved | No | 16 features | Train-only fit | No | LOF 0.0039, OC-SVM 0.0029, DAE 0.0044 |
| SHAP | Yes (`run_shap_explainability.py`) | n/a | No | 14 features | Computed for **2,000 sessions only** **[RUN]** | Indicator text only | Explains the leaky original IF |
| GraphRAG | Notebook and script only | n/a | **No**: backend adapter, API route and React page are empty | n/a | n/a | No | 20 evidence rows in `graphrag_evidence.parquet`. **Not a working feature of the application** |

### Specific checks

* **Data leakage:**
  * Present in the original pipeline: in-sample IF, a random-split LSTM and an all-time GNN.
  * Removed in the eval pipeline: time cutoff 2010-11-01 (verified), weekly GNN graphs, training-only
    normalisation.
  * The live system still runs on the leaky original scores.
* **Class imbalance:** about 1 malicious session in 710 in the test period. Accuracy is never reported; PR-AUC is
  the primary metric. This is correct.
* **Thresholds:**
  * IF contamination is 0.02 (fixed). The LSTM uses a percentile threshold and the fusion uses fixed bands.
  * No threshold is chosen from validation data or calibrated to a false-positive budget.
  * `risk_to_100` is a hand-made piecewise mapping, not a probability.
* **False positives:**
  * The deployed policy replay restricts 189 accounts, 173 of them innocent **[DATA]**.
  * In the original fusion, the 1,190 HIGH sessions that drive restrict-tier alerts contain 0 malicious sessions.
* **Reproducibility:** the eval uses 5 seeds, fixed RNGs and stored scores, and I reproduced the IF number. The
  original scripts don't record a seed for the LSTM split. **[NOT VERIFIED]** that reruns reproduce the
  `reports/*.json` figures (would need a rerun of `scripts/run_*.py`).
* **Does fusion help?** No. The best weight-grid point is IF = 1.0 **[DATA]**.
* **Does the paper match the results?**
  * I recomputed the IF number independently.
  * The other macros come from `phase2.json` via `make_paper_assets.py` (spot-checked: fusion 0.0054, LSTM
    0.0014, GNN 0.0021, replay 189/173, latency 43.8 ms, e2e 19/19).
  * The README's `task.md` table ("Verified Real Metrics Data") reports only flag counts, not detection quality.

---

## Phase 3: data pipeline

| Item | Finding |
|---|---|
| Sources used | `logon` (854,859 events), `device` (405,380), `file` (445,581) and `email` (2,629,979). **The `http` (web) logs are not used** **[RUN]**. Only 3,463 of the 7,323 answer-file events (47%) appear in the timeline **[DATA]**; most of the missing ones are web events, so the web-based insider scenarios are largely invisible to every model |
| Time range | 2010-01-02 to 2011-05-17 **[RUN]** |
| Sessions | Logon to logoff per (user, PC). 470,591 sessions, 621 malicious at event level. There are 470,591 logons but only 384,268 logoffs, so about 86k sessions have no logoff. How their end is chosen is **[NOT VERIFIED]** (needs a read of `run_feature_engineering.py` session-closing logic) |
| Labels | Built from the CERT answers files into `results/labels/session_labels.parquet` (`y`, `mal_scenario`, `mal_insider`, `first_mal_ts`, `y_user`, `y_window`) **[DATA]** |
| Missing values and duplicates | **[NOT VERIFIED]** in depth. The alert adapter treats missing features as 0 |
| Employee identity | CERT LDAP user IDs, seeded into `org_users`. Location and IP are **simulated** from a home office per user (CERT has no network data) **[CODE]** |
| New activity | **Not supported.** There is no endpoint or worker that takes raw activity events, builds features and runs a model. The Redis-stream consumer accepts already-scored alerts and is off by default. **Real-time detection is not implemented; the "live" flow is a replay of precomputed scores** **[CODE]** |

---

## Phase 4: risk scoring and correlation

| Item | Implementation | Finding |
|---|---|---|
| Alert score | `risk_to_100(final_risk_score)`: 0–0.25 maps to 0–39, 0.25–0.5 to 40–69, and 0.5–0.7 to 70–100 | Hand-tuned. A score of 0.70 already counts as 100. Not a probability **[CODE]** |
| Weights | 0.33 / 0.33 / 0.34 | Not justified by data; the grid search prefers IF only |
| Aggregation | `combine(current, incoming) = max + 0.25 × min`, capped at 100 | Simple and explainable. Repeated moderate alerts accumulate (e.g. 45 then 45 gives 56.25) **[CODE]** with tests |
| Decay | Exponential, half-life 24 h, in Redis | Persists across restart (AOF) **[RUN]** |
| Threat type | `classify_threat` heuristics on file, USB, after-hours and PC counts | **Semantically weak.** USB activity is labelled "Unusual data upload to personal cloud". The fallback label "Repeated failed access to restricted share" is applied to model alerts that have no failed-access data. "Disabled endpoint agent" is never produced by the models, only by the synthetic replay extras **[CODE]** |
| Severity | From the fusion band. "critical" only when HIGH and all 3 models agree | **[CODE]** |
| Deduplication | By external `alert_id` (session id) | Works **[CODE]** |
| Correlation and incidents | **None.** Each alert is its own row; only playbook escalation counts repeats of one threat type in a window. There is no incident object | **[CODE]** |
| Session vs user risk | Each alert stores `user_risk_after`; the live user risk is in Redis, with a copy in `org_users.risk_score` | No separate risk-history table; history can be rebuilt from alerts **[CODE]** |
| Behavioural baselines | The `user_baselines` table holds work hours, workdays, known devices and home city, derived from CERT logons | Used for login risk and `time_deny`. The home city is simulated **[CODE]** |
| R4: undo vs risk | Undo lifts actions but **does not lower the rolling risk** | Verified live: risk stayed at 75 after undo, and the next login still required MFA. Only the false-positive action lowers risk, by 50% of that alert's score **[RUN]** |

---

## Phase 5: IAM and prevention

| Feature | Implemented | Works | Linked to detection | Enforced where | Persists after restart | Audited |
|---|---|---|---|---|---|---|
| Employee login (password + TOTP) | Yes | Yes **[RUN]** | Risk feeds login scoring | Backend | Sessions in Redis **[RUN]** | Yes |
| Risk-adaptive login | Yes: new country, impossible travel, new device, off-hours, 0.5 × user risk | Yes **[RUN]** (MFA required after alert) | Yes | Backend | Yes | Yes |
| Step-up MFA | Yes: login and session step-up | Yes **[RUN]** | Yes | Backend | Yes | Yes |
| Session revocation | JWT plus a Redis session check on every validation | Yes: instant **[RUN]**; still revoked after restart **[RUN]** | Yes | Backend | Yes | Yes |
| RBAC and ABAC | YAML policy: roles, categories, department scope, risk conditions, device trust | Yes **[RUN]** | Risk thresholds in ABAC | **The calling app** (`/iam/authz/check` is a decision point; the portal enforces it) | Yes (Postgres) **[RUN]** | Every decision **[RUN]** |
| Resource and category restrictions | Rows in `user_restrictions` | Yes **[RUN]** | Yes | Backend decision, app enforces | **Yes**: still denied after restart **[RUN]** | Yes |
| Suspension | Staged, needs `soc_lead`, 900 s confirm window | Yes **[RUN]**; an analyst gets 403 **[RUN]** | Yes | Backend: login and authz refuse | Yes | Yes |
| Two-person rule | 2 distinct approvers for privileged job roles | Unit tests pass **[RUN]**; not exercised live | Yes | Backend | Yes | Yes |
| Rate limit | 10 automatic disruptive actions per 60 s, then staged | Unit tests **[RUN]** | Yes | Backend | Redis | Yes |
| Undo | Adapter stores the previous state and reverts it | Yes **[RUN]** (10 and 6 actions undone) | n/a | Backend | Yes | Yes |
| Hash-chained audit | SHA-256 chain plus a Postgres append-only trigger | Chain verified over 1,379 entries; trigger rejected an UPDATE **[RUN]** | n/a | Database | Yes | n/a |
| SOC authentication and roles | analyst < lead < admin | Role checks return 403 correctly (ingest, audit, policy edit) **[RUN]** | n/a | Backend | n/a | Logins audited |
| External IdP / EDR / proxy | **Stubs** | No | n/a | **Nowhere outside this system** | n/a | n/a |

### Security weaknesses found

| ID | Finding | Evidence | Severity (prototype context) |
|---|---|---|---|
| S1 | **No brute-force protection** on employee login, SOC login or MFA verify. A 6-digit TOTP can be guessed for 300 s with no attempt limit | **[CODE]**; not load-tested | High |
| S2 | **Demo trust settings are active in this deployment.** `SOC_DEMO_AUTOLOGIN=true` (anyone who can reach port 8000 gets a lead or admin SOC token without a password) and `IAM_DEMO_ENDPOINTS=true` (`/iam/dev/totp/{user}` returns any user's current TOTP code to the service key) | **[RUN]** both confirmed | High if exposed on a network |
| S3 | **`SERVICE_API_KEY` is the Compose default** (not set in `.env`). That key can ingest alerts, call authz, log any user in without a password (`trusted_caller`), override timestamps and read TOTP codes | **[RUN]** (the e2e used the default key) | High if exposed |
| S4 | **TOTP secrets are derived from `SECRET_KEY` + user id** (a demo design), so anyone with `SECRET_KEY` can generate every employee's MFA codes. `POSTGRES_PASSWORD` equals the value in `.env.example`. `SECRET_KEY` differs from the example (not printed), but its text looks like a placeholder phrase | **[RUN]** | Medium |
| S5 | **Caller-supplied authz context is trusted.** Leaving out `device_id` makes the device count as "trusted", and `session_id` is not checked against the user, so the caller could present another user's MFA session | Device default **[RUN]**; session mismatch **[CODE]** | Medium (needs the service key) |
| S6 | **The portal lets the employee type the device ID at login**, so device identity is self-asserted and a `block_device` restriction can be sidestepped by entering a different ID (which only adds new-device login risk) | **[CODE]** `employee_portal/app/main.py:176` | Medium |
| S7 | **SOC access tokens are stateless.** Deactivating an operator or changing their role takes effect only when the 30-minute access token expires (refresh does check `is_active`). There is no SOC logout or revocation | **[CODE]** | Low |
| S8 | **An unconfirmed suspension fails open.** If no lead confirms within 900 s, the suspension expires and is not applied (by design, tested) | **[RUN]** unit test | Design choice; document it |
| S9 | **Sensitive actions require MFA only when the user is already flagged.** An unflagged user does sensitive actions with a password-only session | **[CODE]** | Design choice |
| S10 | **`/iam/auth/login/{id}/status` needs no authentication**, so login IDs can be enumerated | **[CODE]** | Low |
| S11 | **The audit chain is not anchored outside the database.** A database superuser can disable the trigger and rewrite the whole chain consistently | **[CODE]** | Low (stated in the migration) |

**Can an employee bypass a restriction?**
* **Directly, no.** Through the portal, every protected action goes through `/iam/authz/check`.
* **Indirectly, yes:**
  * through S6 (the self-asserted device ID);
  * by any application that does not call the decision point (enforcement only covers apps that integrate it);
  * by anyone holding the default service key (S3).

---

## Phase 6: end-to-end workflows

| Workflow | Status | Evidence |
|---|---|---|
| **A** Activity → ingestion → features → AI detection → alert | **Not implemented live.** Features and scores are produced offline. The app only receives precomputed scores through `replay_cert_stream.py` or `POST /soc/ingest/alert`. No model runs inside the system | **[CODE]**, grep **[RUN]** |
| **B** Alert → risk → threshold → policy → IAM action | **Works.** Risk 90 gave the terminate tier, and 6 action types executed in 164 ms; risk 75 gave the restrict tier | e2e and probe **[RUN]** |
| **C** Alert → SOC → inspection → approval → restriction → enforcement | **Works.** A critical alert staged a suspension, an analyst got 403, a lead approved, and the suspended login was refused. Dashboard click-through was not repeated in a browser today | **[RUN]** via API |
| **D** Login → normal access → risk rises → step-up → restricted op → denial | **Works:** login, USB and cloud allowed, then alert, session revoked, uploads denied and next login needs MFA. Driven through the API with the service key; the portal path is covered by its 28 tests, not run live today | **[RUN]** |
| **E** Undo → restriction removal → session restoration → audit | **Mostly works.** Restrictions are lifted and the account restored (10 and 6 actions undone), with audit entries. Session restoration exists in the code (`SessionStore.restore`) but was **[NOT VERIFIED]** live. **The risk score is not reset (R4)**, so access is not fully back to normal | **[RUN]** |

---

## Phase 7: SOC console and other UIs

| Area | Finding |
|---|---|
| Overview | KPIs come from `/soc/stats` (database). Live via WebSocket, with 5 s polling as a fallback **[CODE]** |
| Alerts | Severity, status and text filters (`fSev`, `fSt`, `fQ`). Details show indicators, model scores and session features. Actions: contain, dismiss and the SOC action endpoints **[CODE]**; the endpoints work **[RUN]** |
| Response center | Pending actions, approve and reject, action-log filters (`fAct`, `fU`), undo. Backed by working endpoints **[RUN]** |
| Employees | The identity directory comes from the database: profile, baseline, devices, restrictions and alerts **[RUN]** via API |
| Risk analytics | The React `ModelAnalytics` page reads `reports/*.json` from the **original** pipeline: flag counts and loss curves, not label-based performance. It does not show the paper's evaluation |
| Demo fallback | **When the backend is unreachable, the console generates random alerts with `Math.random()` and labels the page "Demo mode"**. A viewer who misses the label could take them for real |
| Current data | 85 alerts in the console. **52 are latency-test alerts, 2 e2e, 1 audit probe and 6 synthetic replay extras**; only 24 come from the model replay **[RUN]** |
| Empty pages | React `Dashboard`, `Alerts` and `GraphRAG` are empty files; the routes used are Login, ModelAnalytics and SocConsole |
| Not verified | A visual click-through of every console page and button in a browser today, plus accessibility and responsiveness |

---

## Overall verdict

* **Working and verified:** the response side. Alert ingestion, risk, policy, automatic and staged enforcement,
  approvals, undo, session revocation, RBAC/ABAC decisions, persistence across restarts and the tamper-evident audit
  log all worked live, and all 170 backend tests and 28 portal tests pass.
* **Not working as an online system:** detection. Models are trained and scored offline, and the app replays their
  stored scores. The scores the live system uses come from the original pipeline, which leaks future information,
  and its HIGH band contains no malicious sessions. The leak-free evaluation shows the detectors are weak (best
  PR-AUC 0.0070, 5× chance).
* **Simulated:** enforcement targets (mock adapter), locations and IPs, the synthetic replay extras, and the
  console's offline demo mode.
* **Not implemented:** live feature extraction and inference, GraphRAG in the app, incident correlation, external
  IdP/EDR integration and brute-force protection.

## Priority fixes (not applied; you asked for no changes)

1. **Lock down demo settings** before any shared or networked demo:
   * set `SOC_DEMO_AUTOLOGIN=false` and `IAM_DEMO_ENDPOINTS=false`;
   * set a random `SERVICE_API_KEY` and `POSTGRES_PASSWORD`;
   * generate `SECRET_KEY` with `secrets.token_hex(64)` (S2–S4).
2. **Add attempt limits** with a Redis counter on login, SOC login and MFA verify (S1).
3. **Point the live system at leak-free scores:**
   * feed it the eval pipeline's time-ordered IF scores instead of the original fusion, or retrain the original
     models with a time split;
   * fix the model label that names CNN.
4. **Gate playbooks at risk ≥ 70** (`playbook_min_risk: 70`) and keep blocking analyst-confirmed, as the paper
   recommends.
5. **Make undo optionally reset or forgive risk** (R4); validate `session_id` against the user in authz (S5); stop
   trusting a missing `device_id` (S5); bind the device ID to a server-issued cookie in the portal (S6).
6. **Rename or drop the misleading threat labels**, and add simple incident grouping per user per day.
7. **Add a minimal online scoring path**, for example an endpoint that computes the 16 features for a finished
   session and calls the saved Isolation Forest, so Workflow A exists.
8. **Clean the demo data** before presenting (`scripts/reset_iam_demo.py --yes` then a replay), and make the
   console's demo mode impossible to miss or remove it.

## Evidence files
* `results/audit_2026-11-20/soc_e2e_rerun.json`: today's 19/19 end-to-end run.
* `results/audit_2026-11-20/live_probes.json`: today's 19 extra probes (auth rejection, restart persistence,
  context trust, undo and risk).
* Original paper inputs were left unchanged; `results/soc_e2e.json` was restored byte-for-byte.
