# Phase B: model integration map and plan (shadow mode)

Written on 2026-11-20 from the code and artefacts on disk. Phase B puts the **leak-free** detector into the running
system **in shadow mode**:
* it scores sessions and records what it *would* alert on and what the policy *would* do;
* it never creates SOC alerts, never changes user risk and never triggers enforcement.

The live alert path (`/soc/ingest/alert`, response policy, enforcement) and its current demo data are unchanged.

## 1. What exists today (inspected)

### Trained artefacts

| Artefact | Built by | Training data | Leakage | Loaded by the running backend? | Decision |
|---|---|---|---|---|---|
| `models/isolation_forest.pkl` (632 KB, sklearn IF, 16 features incl. psychometrics) | `scripts/run_isolation_forest.py` | **all 470,591 sessions**, scored in-sample | **Yes**: fitted on the periods it scores | No | Keep for history; **not deployed** |
| `models/lstm_autoencoder.pt` | `scripts/run_lstm.py` | random 80/20 split across time | **Yes**: future sessions in training | No | Not deployed (at chance in the leak-free evaluation: PR-AUC 0.0014) |
| `models/cnn_model.pt` | `scripts/run_cnn.py` | 85/15 split | **Yes** | No | Not deployed |
| `models/gnn_model.pt` | `scripts/run_gnn.py` | one all-time graph | **Yes**: future edges | No | Not deployed (weekly re-implementation is weak: 0.0021) |
| `datasets/processed/final_risk_scores.parquet` (fusion 0.33/0.33/0.34) | `scripts/run_fusion_engine.py` | from the leaky models above | **Yes** | Read by `replay_cert_stream.py` and the legacy API; the source of the 24 demo replay alerts | Kept as historical demo data; **not used by Phase B** |
| Leak-free evaluation models (`eval/detectors.py`) | `eval/run_experiments.py` | sessions starting before 2010-11-01 | **No** | Not saved: only their scores in `results/scores/` | **Source of the deployed model** |
| **`models/deployed/if_nopsych-v1.*`** (new) | `scripts/build_deployed_model.py` | 299,548 sessions starting before 2010-11-01 (380 of them malicious; labels **not** used) | **No** | Yes, in shadow mode | **Deployed (shadow)** |

### Preprocessing and features

* **Sessions and features:** `scripts/run_feature_engineering.py` turns `master_timeline.parquet` (logon, device,
  file, e-mail; **no web log**) into `isolation_forest_features.parquet`.
  * One row per (user, PC) logon session.
  * 16 columns, of which the deployed model uses 11: `total_events`, `login_count`, `logout_count`,
    `file_access_count`, `usb_connect_count`, `usb_disconnect_count`, `email_sent_count`, `after_hours_events`,
    `weekend_events`, `session_duration_minutes`, `unique_pcs`.
  * `login_count` and `unique_pcs` are constant by construction (paper, Section III).
  * The five psychometric columns are **dropped**: the evaluation shows no loss without them (PR-AUC 0.0077 vs 0.0070
    with them), and personality scores penalise traits, not conduct.
* **Training and test are consistent.** The eval pipeline and the deployed model use the same parquet, the same
  column order and no scaling (Isolation Forest needs none). The backend scorer takes the same 11 named fields; a row
  missing any of them is rejected, never zero-filled.
* **Gap: no online feature extraction.** There is still no online session builder, so new activity cannot be turned
  into features inside the backend. This is Phase C1. In Phase B, sessions come from the processed CERT data,
  replayed through the scoring API exactly as a live pipeline would post them.

### Evaluation evidence for the deployed model (seed 0, time-ordered test period, 171,043 sessions, 241 malicious)

| Metric | Value | Source |
|---|---|---|
| Rebuilt model reproduces the evaluated run | max abs diff **0.0** on 171,043 sessions | `scripts/build_deployed_model.py` vs `results/scores/time/if_nopsych/seed0.parquet` |
| NumPy runtime vs scikit-learn | max abs diff **0.0** | same script |
| Session PR-AUC / ROC-AUC | **0.0077** / 0.874 (random: 0.0015 / 0.50) | manifest; matches `phase2.json` |
| Precision@100 / @1000 | **0.0 / 0.0** (no malicious session in the top 1,000) | manifest |
| User-level PR-AUC (max score per user) | **0.209** (31 insider accounts among 918 users; random 0.030) | manifest |
| Would-alert rate (risk ≥ 40) | 2.11% of test sessions (≈ 3,600 over 6.5 months) | manifest |

**These numbers are why prevention stays off.** The model ranks users usefully but its session alerts are almost all
false positives. Phase B therefore records its decisions in shadow and does not act on them.

### Where today's alerts come from (and which are test data)

| `soc_alerts.model` | Count | What it is | Treatment in Phase B |
|---|---|---|---|
| IF+LSTM+GNN+CNN fusion (0/1/2 of 3 agree) | 24 | Demo replay of the leaky fusion scores, 2026-10-29 | Genuine demo data; compared against shadow scores by session id |
| replay extra (synthetic) | 6 | Synthetic scenarios (no session) | Demo data; no session to compare |
| soc_latency, soc_e2e, audit_probe; the 2026-11-20 IEB0153 portal alert | 56 | **Test-generated** (historical test data) | **Excluded** from every comparison and summary (`backend/app/domain/detection/test_data.py`) |

## 2. Integration design

```
processed CERT sessions ──► scripts/shadow_replay.py ──POST /api/v1/detection/shadow/score (service key)──►
   ShadowScoringService:
     IsolationForestRuntime (verifies sha256, NumPy only) → raw score
     Calibration (training quantiles) → 0-100 risk, would_alert (≥ 40), tier
     PolicyEngine.evaluate (pure function) → actions the policy WOULD plan
     ──► shadow_scores table  (no soc_alerts row, no Redis risk change, no enforcement, no WebSocket alert)
GET /api/v1/detection/model | /shadow/summary | /shadow/scores  (SOC analyst)
scripts/shadow_validate.py → results/phase_b/shadow_validation.json
```

**Safety properties:**
1. **No way to switch to active.** `DETECTION_MODE` accepts only `shadow` (and `off`). `active` is refused at
   start-up, because no active path is implemented.
2. **Read-only use of shared state.** The shadow service is given only the policy engine. It has no access to the
   risk scorer, the ingest service or the enforcement service, and a test checks that alerts, actions, restrictions
   and Redis risk stay unchanged.
3. **Integrity.** The artefact is loaded only if its sha256 matches the manifest; it is a NumPy `.npz` loaded with
   `allow_pickle=False`.
4. **Additive database change.** Migration 0004 only adds two tables (`detection_model_versions`,
   `shadow_scores`). A backup is taken first. No existing row is changed.
5. **Test data stays out.** Shadow rows carry a `source` tag; validation uses only `cert_replay`. Test-generated alerts
   are excluded by an explicit list.

## 3. Implementation steps (in order)

| Step | Work | Depends on |
|---|---|---|
| B2 ✔ | `scripts/build_deployed_model.py`: train, reproduce, export the NumPy runtime artefact, manifest with sha256 and calibration | n/a |
| B1 | Migration 0004 plus ORM models: `detection_model_versions`, `shadow_scores` | backup |
| B3a | `IsolationForestRuntime` (done), `ShadowScoringService`, `DETECTION_MODE` guard, model loaded at start-up (fails closed: no model means no shadow scoring, and the rest of the API keeps working) | B1, B2 |
| B3b | API: `POST /detection/shadow/score` (service key or SOC lead), `GET /detection/model`, `/shadow/summary`, `/shadow/scores` (analyst) | B3a |
| B3c | Mount `./models` read-only into the backend container | B3a |
| B4a | Tests: runtime parity on fixtures, calibration monotonicity, sha256 tampering refused, shadow scoring creates no alert/action/risk, auth on endpoints, mode guard | B3 |
| B4b | `scripts/shadow_replay.py`: post all 171,043 test-period sessions through the live API | B3, B3c |
| B4c | `scripts/shadow_validate.py`: API scores = offline evaluated scores; label metrics reproduced; comparison with the 24 genuine replay alerts; test records excluded | B4b |
| Later (not in Phase B) | Switching the replay or alerts to the new scores, `playbook_min_risk: 70`, recalibration on a validation month, online feature extraction (Phase C) | your decision |

## 4. Results (run on 2026-11-20 against the live Docker stack)

Steps B1–B4 are done; B2 is the model build in §3. Evidence is in `results/phase_b/shadow_replay_run.json` and
`results/phase_b/shadow_validation.json`.

**Deployment:**
* Before the change, the database was backed up to `db_backups/2026-11-20_pre_phase_b/` (sha256 in
  `SHA256SUMS.txt`) and the table counts were recorded in `counts_before.txt`.
* Migration `0004_detection_shadow` ran on start-up, and the backend logged
  `shadow detection loaded … mode=shadow version=if_nopsych-v1`.

**Replay through the live API** (`scripts/shadow_replay.py`): 171,043 test-period sessions in 86 batches, 69.5 s
(about 2,460 sessions/s; NumPy scoring 14.7 s of that), 0 duplicates.

| Check (`scripts/shadow_validate.py`) | Result |
|---|---|
| Completeness | 171,043 / 171,043 sessions; 0 missing, 0 duplicates, 0 user mismatches |
| Live API score vs the evaluated offline score | max abs diff **1.1 × 10⁻¹⁶** over 171,043 sessions |
| Label metrics from the live scores | session PR-AUC **0.0077**, ROC 0.874, **P@1000 = 0**; user-level PR-AUC **0.209** (same as the manifest and `phase2.json`) |
| Would-alert sessions (risk ≥ 40) | 3,605 (2.11%); **12 malicious**; a random ranking at the same volume would give about 5.1 |
| High tier (risk ≥ 70) | 346 sessions, **0 malicious** |
| Insider accounts reached by at least one would-alert | 16 of 31 |
| What prevention would have done | **3,604 of the 3,605 would-alerts carry a disruptive plan** (tier or playbook actions). It would have restricted **98 users, 82 of them innocent** |
| Existing SOC alerts | 86 total; **56 test-generated, excluded** (52 `soc_latency`, 2 `soc_e2e`, 1 `audit_probe`, 1 audit portal test; none matches a scored session); 30 genuine; 5 genuine alerts fall in the test period, all for insider ABC0174 (3 of them malicious sessions); the new model scores them at risk 23–32, i.e. **would not alert** |
| Isolation | `soc_alerts` 86, `enforcement_actions` 400, `user_restrictions` 226, `audit_log` 1,447 (identical hash chain md5 `488c46c7…`), `access_events` 228, `authz_decisions` 319, `users` 4, the sum of `org_users.risk_score` and all 59 Redis risk keys: **all unchanged** |

**Tests:**
* Backend: 190 passed (9 new in `test_shadow_detection.py`). They cover runtime parity with the stored evaluation
  scores, monotonic calibration, rejection of missing features, a tampered artefact refused, active mode impossible
  to configure, the test-alert classifier, shadow scoring creating no alert/action/restriction/audit/risk change,
  idempotency, caller authorisation, and that the API works without a model.

**What this means:**
* The integration is correct: the live path reproduces the evaluated detector exactly.
* The detector is still not fit to act:
  * its would-alerts are 99.7% false positives;
  * its high tier contains no malicious session;
  * with the current policy, prevention would have restricted 82 innocent users to reach 16 insider accounts.
* **Keep `DETECTION_MODE=shadow`.** Before any active mode:
  * use user-level ranking (the signal that exists);
  * gate playbooks (`playbook_min_risk: 70`);
  * require analyst confirmation for blocking actions;
  * recalibrate on a held-out month;
  * build online feature extraction (Phase C).

## 5. Phase C1/C2: online sessions from raw events (shadow), 2026-11-20

**Workflow A now has a live path:** raw activity events, then the session builder, then features, then the deployed
model, then `shadow_scores`. It is still shadow only: no alert, risk change or enforcement.

* **Builder:** `backend/app/application/detection/sessions.py` reproduces `scripts/run_feature_engineering.py`:
  * per (user, PC), a logon opens a session and a logoff or the next logon closes it;
  * events outside a session are not used;
  * the 11 features use the same after-hours (07–19) and weekend rules.
* **State:** only running aggregates per open session are kept, in Redis (`detect:open:<user>|<pc>`). No raw events
  are stored.
* **Endpoints:**
  * `POST /api/v1/detection/events` (service key or SOC lead; up to 20,000 events; organisation-local timestamps;
    time-zone-aware timestamps rejected);
  * `POST /api/v1/detection/sessions/flush` (closes trailing sessions);
  * `GET /api/v1/detection/sessions/open` (analyst).
* **Session ids:** deterministic (`ev-` + hash of user, PC and start), so re-delivery is idempotent.

**Validation:**

| Check | Result |
|---|---|
| In-process parity, full test period (`master_timeline` events → builder vs `isolation_forest_features.parquet`) | 1,584,647 events → **171,043 / 171,043 sessions, every feature identical** (10.8 s) |
| Live stream through the API (`scripts/event_replay.py`) | 1,584,647 events in 84 requests, 161.6 s (about 9,800 events/s, max request 2.0 s); 171,043 sessions closed; 105 events outside any session (activity before the first logon of the window); 3,605 would-alerts |
| Online vs offline sessions (`scripts/event_validate.py`) | 171,043 matched on (user, PC, start), 0 unmatched; **score diff 0.0, risk diff 0.0, 0 decision or tier disagreements** |
| Isolation | alerts, actions, restrictions, access history, accounts, `org_users.risk_score` and all Redis risk keys unchanged. The audit log gained 2 entries: my own SOC sign-ins (`analyst1`, 11:48 and 12:58) for the API checks; the first 1,447 entries still hash to `488c46c7…` |
| Tests | 197 backend tests pass (7 new in `test_online_sessions.py`: session rules, ties, outside-session events, state across deliveries, rejected time zones, one-day parity with the offline features, API shadow-only behaviour, auth and validation) |

**Run note:** the first replay attempt stopped after one batch (a request went over the 20,000-event limit). Its
completed sessions were identical and were deduplicated by their deterministic ids. The builder's temporary open-session
keys from that attempt (919 keys, `detect:open:*`, created by the attempt itself) were cleared before the re-run. No
pre-existing data was touched.

**Still not done (needs your decision):**
* C3: incident grouping and lifecycle.
* C4: risk history.
* A real activity source (endpoint agent or SIEM) in place of the CERT stream.
* Any move from shadow to acting on scores.

## 6. Phase C3: incidents, 2026-11-20

An **incident** groups one employee's related SOC alerts:
* an alert joins the employee's active incident if it falls within `INCIDENT_GROUP_WINDOW_HOURS` (24) of that
  incident's alerts; otherwise it opens a new incident, linked to the previous one;
* the incident carries the highest severity and risk of its alerts and a title from its threat types.

**Lifecycle:** `open → acknowledged → investigating → resolved → closed`.
* Resolving needs a resolution: true positive, false positive, benign, duplicate or inconclusive.
* Closing, and reopening a closed incident, need a SOC lead; resolved incidents can be reopened.
* Analysts cannot work incidents about their own employee identity, or assign one to its subject.
* Every change is written to the incident timeline **and** the hash-chained audit log (`incident.*`), and pushed to
  the console.

**Boundaries:**
* Incidents never change user risk, alert status or enforcement actions; responses stay per alert.
* Test-generated alerts are never grouped (`backend/app/domain/detection/test_data.py`).
* Shadow-mode scores are not alerts and do not create incidents.

**Code:**
* `backend/app/domain/incidents.py` (rules)
* `backend/app/application/incidents.py` (service; called by alert ingestion)
* `backend/app/presentation/api/v1/iam/incidents.py` (`/api/v1/soc/incidents`: list, counts, detail, acknowledge,
  investigate, assign, notes, resolve, close, reopen)
* migration `0005_incidents` (3 new tables)
* SOC console: new **Incidents** tab, incident panel and "Active incidents" KPI
* `/soc/stats` gains `active_incidents` and `unassigned_incidents`

**Deployment and backfill:**
* The database was backed up first to `db_backups/2026-11-20_pre_c3/`; migration 0005 was then applied by a backend
  restart.
* `scripts/backfill_incidents.py` (dry run by default) grouped the 30 genuine demo alerts into **5 incidents**. The 56
  test-generated alerts were skipped.
* Comparison with the backup:
  * `soc_alerts` (ids, status, risk), `enforcement_actions`, `user_restrictions`, `org_users` (state, risk),
    `access_events`, `authz_decisions` and `shadow_scores` are **identical**; Redis risk is unchanged;
  * the audit log only gained the 35 `incident.*` entries, and its first 1,449 entries hash as before.

**Tests:** 204 backend tests pass (7 new in `test_incidents.py`):
* grouping and the 24 h gap;
* test alerts skipped;
* the full lifecycle with role checks and invalid transitions;
* resolved incidents not absorbing new alerts;
* no change to risk, alerts or actions;
* the self-rule and assignment checks;
* audit and counts.

**Browser:** the Incidents tab, its filters and the incident panel were checked live, read-only (no lifecycle action
was taken on the demo incidents).

**Not done:**
* C4: a risk history table.
* Linking an alert's panel back to its incident.
* Incident SLAs and metrics (time to acknowledge or resolve).
* Using incident resolutions as labelled feedback for the model.

## 7. Phase C4: risk history, 2026-11-20 (verification pending)

**What C4 adds:**
* Every change of an employee's rolling risk is recorded in the new `risk_history` table: event time, risk before
  (decayed) and after, delta, cause (`alert` or `false_positive`), the alert behind it, the actor, source
  (`live`/`backfill`) and `is_test`.
* Recording happens at the only two places risk changes: alert ingestion and marking an alert a false positive. It
  never changes a risk value.
* Changes caused by test-generated alerts are kept and flagged (`is_test`), because they really changed the score.
* API: `GET /api/v1/soc/risk/{user}/history[?include_test=false]` (analyst), returning the changes plus the current
  decayed risk and the decay settings.
* SOC console: the employee panel shows a risk-history step chart (alert and restrict tier lines; test points in grey)
  and the last 12 changes.

**Code:**
* `domain`: none.
* `application/risk_history.py`; hooks in `application/iam/ingest.py` and `application/iam/enforcement.py`.
* `presentation/api/v1/iam/risk.py`.
* Migration `0006_risk_history`.
* `scripts/backfill_risk_history.py` (dry run by default).

**Done:**
* 209 backend tests pass (5 new in `test_risk_history.py`): before/after and decay arithmetic, the false-positive
  reduction, test flagging and filtering, no change to the stored risk, and access control.
* The database was backed up to `db_backups/2026-11-20_pre_c4/` (sha256 in `SHA256SUMS.txt`).
* Migration 0006 is applied.
* The backfill dry run found **0 inconsistencies**: the decay reconstruction reproduces the stored after-risk of all
  86 alerts.
* The backfill was applied: 86 `source='backfill'` rows (56 flagged `is_test`; the first alert of each of the 59 users
  has an unknown `risk_before`).
* The Redis risk fingerprint was identical before and after the backfill (59 keys, `212f4810…`).

**Disk incident and recovery:**
* Right after the backfill, drive C: ran out of space (0 MB free; Docker's virtual disk lives on C:). Docker's file
  system turned read-only, PostgreSQL stopped accepting commands and, later, Redis exec failed with I/O errors.
* After the Recycle Bin was emptied (16 GB free), Docker Desktop and its WSL VM were restarted. No volume was reset,
  recreated or deleted.
* **PostgreSQL** logged "database system was not properly shut down; automatic recovery in progress", replayed its WAL
  ("redo done") and came up accepting connections.
* **Redis** reloaded its append-only file.

**Verification after recovery (2026-11-20):**

| Check | Result |
|---|---|
| PostgreSQL / Redis connectivity | `pg_isready` accepting connections; Redis `PONG` |
| Schema | `0006_risk_history` |
| Backfilled rows survived | 86 rows (30 genuine, 56 `is_test`) |
| Redis risk scores | 59 keys, fingerprint `212f4810…`, identical to before the incident |
| Live database vs pre-C4 backup (restored into a temporary database, then dropped) | **Identical:** `soc_alerts` (id, status, risk), `enforcement_actions`, `user_restrictions`, `org_users` (state, risk), `access_events`, `authz_decisions`, `shadow_scores` (342,086), `incidents` (5), `audit_log` (1,485 entries, same hash). The only difference is the new `risk_history` table |
| Audit chain (`/soc/audit/verify`) | ok, 1,486 entries (the one new entry is the SOC sign-in for this check) |
| History API | ABC0174: 5 genuine changes with decay-consistent before/after. BWP0202: 2 changes, both `is_test`; `include_test=false` returns 0. Unknown user 404; no token 401 |
| Detection and incidents | still `shadow`; 5 incidents, all open and unchanged |
| Browser (employee panel) | renders, no console errors |

**Defects found in the browser and fixed:**
1. The 40/70 tier guide lines were invisible (drawn in the border colour).
2. When all of a user's changes share one timestamp (e.g. BWP0202's two test alerts), the chart collapsed onto its
   left edge. Changes less than a minute apart per point are now spread evenly.
3. The change table overflowed the panel.

After the fixes: the guide lines show, BWP0202's two points are grey (test) and separated, tags read "test data" and
"backfill", and the table no longer scrolls.

**Observations:**
* **The backfill writes no audit entry.** It only adds `risk_history` rows. Live changes are audited through their
  alert and false-positive entries.
* **BWP0202's current risk (73.5) comes entirely from test alerts.** With test data hidden its history is empty. The
  deferred clean-up would address it.
* **Recurrence risk:** Docker's disk image is still on C:. Moving it to E: (Docker Desktop → Settings → Resources →
  Advanced → Disk image location) would prevent this.
