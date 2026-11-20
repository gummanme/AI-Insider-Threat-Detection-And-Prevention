# AI-ITDPS supplementary audit (20 November 2026)

This report continues `AUDIT_REPORT_2026-11-20.md` (Phases 1–7) and does not repeat it. Evidence is marked the same
way:

* **[RUN]**: done today on this machine, with the result seen.
* **[BROWSER]**: seen in the built-in browser today.
* **[CODE]**: read in source, not exercised.
* **[DATA]**: read from a stored artefact.
* **[NOT VERIFIED]**: not established, with what would be needed.

## What was done, and what it changed

**What was run:**
* Started the employee portal (`employee_portal/run.py`, port 8100) and walked through it in the browser. The Docker
  stack was already running.
* Walked through the React app (port 5173), the SOC console inside it, and the legacy dashboard (port 8000).
* Ran 12 non-destructive security probes against the API. Results are in
  `results/audit_2026-11-20/security_probes.json` and `security_probes_rerun.json`.

**What it changed.** Nothing was deleted or reset, and no source file was edited. These changes were made by the
tests:

| Change | Detail |
|---|---|
| 1 portal alert for IEB0153 | "Bulk file download before resignation", from the documented demo scenario: 5 downloads |
| 4 automatic actions for that alert | All 4 undone afterwards; the user's rolling risk stays at 65 |
| Failed-login audit entries | 1 wrong portal password, 8 wrong passwords each for AAL0706 and AAE0190, 8 wrong SOC passwords for `analyst1` |
| Short IAM sessions | AAL0706, AAE0190 and AOB0019. The ones I opened by API were logged out; the browser session was signed out |
| 2 rows in the legacy `users` table | `audit.probe.<timestamp>@example.com` (role `admin`, random password not kept) and `audit.probe.ui@example.com` (registered through the React UI). Delete them before a demo if you want a clean table |
| 4 sample "downloads" | Recorded in `employee_portal/portal.db` |

Paper assets and `results/` (except the new `results/audit_2026-11-20/` folder) were not touched.

---

## 1. Employee portal

**What it is.** A separate FastAPI app with its own SQLite database (`portal.db`). It acts as the policy
enforcement point: every protected action calls `POST /iam/authz/check` with the service key before it runs
(`app/main.py:106-124`) **[CODE]**. Its own rule monitor (`app/monitor.py`) also posts alerts to the SOC.

| Check | Result |
|---|---|
| Wrong password | Shows "Employee ID or password is incorrect." **[BROWSER]** |
| One-click demo sign-in | The demo cards sign in **with no password**; the server supplies `PORTAL_DEMO_PASSWORD` (`main.py:180-183`). Confirmed: one click opened Irma Booker's workspace **[BROWSER]** |
| Demo MFA button | `/api/login/mfa-demo` and `/api/stepup-demo` fetch the real TOTP code from IAM's dev endpoint, so MFA can be satisfied with one click in demo mode **[CODE]**; the IAM endpoint behind it is confirmed **[RUN]** |
| Bulk-download rule | Downloads 1–4 allowed; the 4th created an alert that blocked `download`, `share` and `removable_media`; download 5 was refused with "Blocked by Security", and "My activity" shows the deny **[BROWSER]** |
| Sensitive file without MFA | An unflagged accountant downloaded the "sensitive" Q3 general ledger with a password-only session **[BROWSER]** (confirms the earlier S9) |
| Self-asserted device ID | Signing in with an unregistered computer ID gave a full session with no step-up. Via the API, `PC-NOT-REGISTERED` was `authenticated`, reason `new_device` only **[RUN]**. Confirms S6 |
| Status badge | The header said "Account normal" while three categories were blocked; the badge shows `account_state` only, not restrictions **[BROWSER]** |
| Sign-in form state | After sign-out the computer-ID field kept the previous value; typing into it appended text (`PC-4040PC-1234`), and that string was accepted as a device ID **[BROWSER]** |
| Server-side enforcement | Every open, download, share, USB, cloud, app and email route calls `enforce()`. Task and message reads are not checked (they are not protected resources) **[CODE]** |
| Session end by the SOC | `validate()` calls IAM `/auth/me` on every request and drops the session on 401 **[CODE]**, covered by a portal test (`test_portal.py:235`) **[RUN]**. Not re-done live in the browser today **[NOT VERIFIED]** |
| Fails closed when IAM is down | Documented, with an `IamUnavailable` handler **[CODE]**. Not tested today, because stopping IAM would interrupt the stack **[NOT VERIFIED]** |
| Alerts are rule-based, not AI | The portal's alerts carry the model "Employee workspace DLP rules" (shown honestly in the alert detail), but the SOC list column is titled **"AI risk score"** **[BROWSER]** |
| Tests | 28 passed (from the previous audit run) |

---

## 2. Security assessment (confirmed vs code-level)

### Confirmed by a live, safe test

| ID | Vulnerability | Test and result |
|---|---|---|
| **V1 (new)** | **Open self-registration on the legacy API, with a caller-chosen role.** `POST /api/v1/auth/register` accepts `"role": "admin"`. `RoleChecker` is defined but never used, so every registered account can read all threats, alerts and analytics | Registered with role `admin`: got 201 with role `admin`, login 200, then 200 on `/alerts`, `/threats` and `/analytics/models`. The React UI offers "Create an analyst account" to anyone **[RUN] [BROWSER]** |
| V2 (S1) | No lockout or throttling on employee login | 8 wrong passwords, all 401, then the correct password was accepted (`authenticated`) **[RUN]** |
| V3 (S1) | No throttling on SOC login | 8 wrong passwords for `analyst1`, all 401, no 429 or lock response **[RUN]** (the real password was not tried) |
| V4 (S10) | Login status readable without authentication | `GET /iam/auth/login/575/status` returned 200 with no token **[RUN]** |
| V5 (S3) | The default service key logs any employee in without a password | 200 `authenticated` **[RUN]** |
| V6 (S2) | The dev endpoint returns any user's current TOTP code | 200 with a code **[RUN]** |
| V7 (S2) | Passwordless SOC **admin** token | 200, role `admin` **[RUN]** |
| V8 (S6) | An unregistered device ID gets a session | 200 `authenticated`, reason `new_device` **[RUN] [BROWSER]** |
| V10 (S5, part) | A missing `device_id` counts as "trusted" in authz | Confirmed in the previous audit **[RUN]** |

### Tested and not confirmed

* **V9, CORS:** an `OPTIONS` request with `Origin: http://evil.example` got no `Access-Control-Allow-Origin` header.
  Only the configured origins are allowed. **[RUN]**

### Code-level concerns (not exploited)

| ID | Concern | Why it was not tested |
|---|---|---|
| S5b | `authz/check` does not check that `context.session_id` belongs to `user`, so another user's MFA session could satisfy step-up | Needs a flagged user plus a crafted call; low value because it already requires the service key |
| S7 | SOC access tokens stay valid for up to 30 min after an operator is deactivated or changes role | Testing needs deactivating an operator (a data change) |
| S11 | The audit chain is not anchored outside the database | By design; the trigger was confirmed to reject UPDATE in the previous audit |
| S12 (new) | The MFA verify endpoint has no attempt limit (6 digits, 300 s window) | Brute-forcing would be a load test, which is out of scope |
| S13 (new) | Three brand names and three login systems (React = legacy users table, SOC = operators, portal = IAM employees) with no single sign-on; credentials are managed in three places | Architectural |

**Overall security posture:** fine for a local, single-user academic demo. **Unsafe on any shared network as
configured**: an unauthenticated client can get a SOC admin token (V7) or a legacy admin account (V1).

---

## 3. Frontend UI/UX audit

### Inventory (what is actually reachable)

| App | URL | Brand shown | Auth | Pages |
|---|---|---|---|---|
| React app | :5173 | "InsiderShield" | Legacy email/password with open registration | Dashboard, AI Model Analytics, Threats, Alerts, GraphRAG, SOC Console (iframe) |
| SOC console | :8000/soc (also inside the React iframe) | "SOC Console" | SOC operators, demo auto-login | Alerts, Prevention, User activity & login approval, Identity & access |
| Legacy dashboard | :8000/ | "SENTINEL-AI", "Neural Triad Dashboard" | None | One static page |
| Employee portal | :8100 | "DTAA Workspace" | IAM employee | Home, My tasks, Documents, Messages, Applications, My activity |

The React files `pages/Dashboard.tsx`, `Alerts.tsx` and `GraphRAG.tsx` are empty, yet those pages render. Their UI
lives inline in `App.tsx`, so the empty files are dead placeholders **[BROWSER] [CODE]**.

### Findings

| # | Where | Finding | Evidence |
|---|---|---|---|
| U1 | React, all pages | Navigation is state-only: the URL stays `/` on every page, so there are no deep links, and back/refresh lose the page | **[BROWSER]** |
| U2 | React Dashboard, Threats, Alerts | Shows **470,591 "Alert records"** and "Open threat queue": every session, including 433,831 LOW ones, is called an alert. The "Alerts" page is the same session list as "Threats" | **[BROWSER]** |
| U3 | React AI Model Analytics | States **"no ground-truth labels are available for this dataset"** and "Precision / Recall / F1: Not available". This is false: CERT answer labels exist and the paper reports label-based metrics. It contradicts the paper | **[BROWSER]** |
| U4 | React and legacy dashboard | AVM0947 is shown as the top "Threat Actor", and the legacy page's sample buttons call AVM0947's sessions "Threat: Bulk USB Exfiltration". **AVM0947 has 0 malicious sessions in the CERT labels**, and all 20 "GraphRAG" sessions are benign | **[BROWSER] [RUN]** |
| U5 | Legacy dashboard | The "Interactive Live Session Threat Profiler" reads a hard-coded `SESSIONS_DATA` object (`index.html:807`), and the "CNN/RNN/GNN ACTIVE" badges are static text. Nothing is live | **[CODE] [BROWSER]** |
| U6 | React + SOC | Signing into React as a self-registered user and opening "SOC Console" auto-signs into the SOC as **"SOC Lead One"**: two identities on screen, two Sign out buttons, nested scroll areas | **[BROWSER]** |
| U7 | SOC alert detail | ~~After clicking Undo on one action, the "Undone" label appeared on a different row.~~ **Corrected during Phase A:** the "Undone" box was the toast notification drawn over the panel, not a row label; the clicked action was the one undone. The real defect is U8 | **[BROWSER] [RUN]**, re-read in code |
| U8 | SOC alert detail | An open detail panel does not refresh: after the API undid the other 3 actions, the panel still showed all 4 as "executed" | **[BROWSER]** |
| U9 | SOC alert list | The column "AI risk score" also covers portal rule alerts and synthetic replay alerts | **[BROWSER]** |
| U10 | SOC | Alerts stay "open" after all their actions are undone (for example yesterday's BWP0202 critical alert) | **[BROWSER]** |
| U11 | SOC | 86 "open alerts", most of them test traffic (52 latency, 2 e2e and 1 probe alert) | **[BROWSER]** |
| U12 | React at 800 px | The page header's "Refresh" and "View" controls are cut off at 800 px width, and wide tables need horizontal scroll | **[BROWSER]** (screenshot) |
| U13 | Portal | Status badge ignores restrictions; sign-in field keeps the old device ID (see §1) | **[BROWSER]** |
| U14 | SOC offline | Generates random demo alerts when the backend is unreachable (previous audit) | **[CODE]** |
| U15 | All | Loading states: the portal and React show content after short waits; no spinners were observed. Error states seen: wrong password (portal), Blocked by Security (portal). React error states for API failure are **[NOT VERIFIED]** (would need the backend stopped) | **[BROWSER]** |
| U16 | All | Accessibility (keyboard order, contrast, screen readers) and mobile layouts were not tested **[NOT VERIFIED]** | n/a |

**What works well:**
* The portal's "Blocked by Security" dialog and "My activity" view are clear.
* The SOC alert detail explains why an alert fired, shows its actions with per-action Undo, and labels the
  portal rule source honestly.
* The SOC live indicator ("Live · push (WebSocket)") is accurate.

---

## 4. Paper vs implementation

The current `paper/main.tex` is largely consistent with the evidence. The status table already marks the enforcement
adapter as simulated, GraphRAG as a template without a language model, and SHAP as Isolation Forest only. Its
limitations list web data, rules-based threat types and simulated locations.

| # | Paper statement | Evidence | Verdict |
|---|---|---|---|
| P1 | "the deployed fusion is worse than the isolation forest alone" | The "deployed fusion" in the experiments is the deployed **weights**, retrained without leakage in `eval/`. The **running system** consumes `final_risk_scores.parquet` from the original pipeline, which leaks future data (previous audit) | **Discrepancy by omission.** Add a sentence: the demo replays the original pipeline's scores, which leak future data and are not the evaluated ones |
| P2 | Status table: "SOC console, employee workspace: Implemented, Tested, E2E" | True for the response path. Not mentioned: demo auto-login, open legacy registration, no attempt limits | **Missing limitation.** Add a security-hardening limitation (demo authentication, no rate limits, default service key) |
| P3 | "undo restores it, including revoked sessions" | Session restore is unit-tested (`test_undo_of_terminate_restores_the_session`). Undo does **not** lower the user's rolling risk, so the next login can still need MFA **[RUN]** | Mostly supported; add "the user's risk score is not reset" |
| P4 | Employee workspace "reports data-loss patterns … as alerts" | True, but these are **rules**, and the SOC labels them "AI risk score" | Supported in the paper; UI wording conflicts |
| P5 | Abstract: "An end-to-end test … passes all 19 checks" and "median 43.8 ms" | Re-run today: 19/19 **[RUN]**. Latency from `soc_latency.json` **[DATA]** | Supported |
| P6 | Isolation Forest PR-AUC 0.0070 | Recomputed independently **[RUN]** | Supported |
| P7 | "all 3,463 that are not web events appear in the timeline" | `cert_label_evaluation.json`: 3,463 of 7,323 answer events in the timeline **[DATA]** | Supported |
| P8 | SHAP on "the 100 highest-risk sessions and 1,900 randomly drawn" | `run_shap_explainability.py:104-110` **[CODE]**; 2,000 sessions in the parquet **[RUN]** | Supported |
| P9 | JIT roles, policy reload rejecting invalid YAML | Tests exist in `test_authz_and_approvals.py` and `test_policy_tiers.py` **[CODE]**, passing in the suite **[RUN]** | Supported |
| P10 | "signs the user out within seconds when the SOC terminates the session" | Portal unit test **[RUN]**; not re-observed in the browser today | Supported by test only |
| P11 | Not in the paper, but in shipped UIs: "no ground-truth labels", "Live Session Threat Profiler", "Triad consensus threats", AVM0947 as top threat actor | Contradicted by labels **[RUN]** | Not a paper error, but reviewers who run the demo will see claims the paper contradicts |

**No fabricated numbers were found in the paper:** every number is a macro from `paper/generated/numbers.tex`, and the
spot checks match. The items still author-only (biographies, funding and so on) are unchanged from
`paper/VERIFY_AND_GAPS.md`.

---

## 5. GraphRAG and SHAP

| | Implementation | Usable in the app? | Verdict |
|---|---|---|---|
| **GraphRAG** | `scripts/run_graphrag.py` builds an f-string template (`run_graphrag.py:72-75`) from fusion scores, top SHAP features, user/PC degree counts and the event count for the **top 20 sessions**. The backend repeats the same template for any session that has a fused score (`parquet_alert_repository.py:224`). There is no language model, no retrieval index and no graph database; the backend `graphrag_adapter.py`, `api/v1/graph.py` and `use_cases/query_graph.py` are empty | **Partly.** React "GraphRAG" accepts a session ID and returns the template sentence (tried on session `977c2ad0…`) **[BROWSER]**. Not connected to the SOC console or to IAM alerts | **Template evidence report, offline-precomputed for 20 sessions plus an on-the-fly template.** The name "GraphRAG" overstates it; the paper already says so. All 20 precomputed sessions are benign **[RUN]** |
| **SHAP** | `shap.TreeExplainer` on the original (leaky, in-sample) Isolation Forest; 100 top + 1,900 random sessions; 14 features | Only through the legacy alert-context API and as "Top feature" lines in IAM alert indicators when the session is among the 2,000. Only 1 of the 2,000 sessions is malicious **[RUN]** | **Offline experiment.** It explains the leaky deployed IF, not the evaluated models, and covers 0.4% of sessions |

---

## 6. Incident lifecycle

**What exists:**
* Alert states: `open` → `contained` (when an analyst runs a manual action) or `dismissed` (false positive)
  **[CODE]**.
* Actions: `pending` → `executed` / `rejected` / `expired` → `undone`.
* False-positive feedback is stored with its features.
* The audit trail is complete.

**What is missing for a coherent lifecycle:**
1. **No incident object.** Related alerts (same user, same day, same scenario) are never grouped. Each alert is a separate
   row, even when several belong to the same person (for example BWP0202 has several open alerts).
2. **No triage states:** no `acknowledged`, `in_investigation` or `resolved/closed`, and no resolution reason other
   than "false positive".
3. **No assignment, ownership or notes** on alerts, and no SLA or timers (apart from the 15-minute suspension expiry).
4. **States don't follow actions.** Automatic actions leave the alert `open`; undoing every action does not reopen or
   close it (U10).
5. **No link from closure back to risk.** Closing or containing an alert does not change the user's risk; undo does
   not either (R4).
6. **No case evidence bundle.** The alert detail, activity and audit entries are separate views.
7. **No reporting:** no mean time to acknowledge or contain, no false-positive rate per detector, although the data to
   compute them is in the tables.

---

## 7. Production readiness vs demonstration readiness

| Dimension | Academic demonstration | Production |
|---|---|---|
| Response layer (risk, policy, enforcement, undo, audit) | **Ready.** 170 tests, live e2e, restart persistence | Needs real IdP/EDR adapters, HA Redis/Postgres, monitoring |
| Detection | **Ready as a research result** (honest, leak-free evaluation) | **Not ready:** offline only, no online scoring, weak signal (5× chance), live demo uses leaky scores |
| Security | **Acceptable on localhost only** | **Not ready:** open admin registration, passwordless SOC admin, default service key, no rate limits, demo TOTP endpoint |
| UI | Usable for a guided demo | Four apps, three brands, conflicting claims, no deep links, UI state bugs (U7, U8) |
| Operations | Docker Compose dev setup (`--reload`, bind mounts, Vite dev server) | Needs production images, secrets management, TLS, backups, log shipping |
| Data | CERT synthetic, simulated geo | Needs real log connectors |

**Verdict:**
* **Demonstration-ready for a supervised, local, final-year demo**, once the demo database is cleaned and the
  misleading UI claims (U2–U5, U9) are avoided or fixed.
* **Not production-ready, and not safe to expose on a network** in its current configuration.

---

## 8. Consolidation: what has to change architecturally

1. **One identity system for people.**
   * Retire the legacy `users` table and `/api/v1/auth` (with open registration).
   * Use SOC operators for analysts and IAM employees for staff, all issued by the IAM service.
   * Later, federate to a real IdP (OIDC) through the existing adapter port.
2. **One analyst UI.**
   * Make the React app the shell and port the SOC console's four views into it as React routes, instead of an
     iframe that has its own login.
   * Retire `dashboard/index.html` (static, hard-coded) and `soc_dashboard_original.html`.
   * Move the useful model analytics into an "Evaluation" page fed by `results/metrics/phase2.json`, not by
     `reports/*.json`.
3. **One alert store.**
   * Retire the parquet-backed `/api/v1/alerts` and `/threats`.
   * Session scores become a read-only "Scores" API (paginated, read from a scores table), and alerts exist only in
     `soc_alerts`.
4. **One detection output contract.**
   * A scoring service writes `scores(session_id, model, score, available_at, model_version)`.
   * The alert adapter reads only from that table.
   * The leak-free eval models (time-split Isolation Forest first) become the deployed models; the original leaky
     parquet is archived.
5. **Online scoring path (new).**
   * An event ingestion endpoint or Redis stream builds the session features when a session closes.
   * It calls the saved model and posts to the existing ingest service.
   * This closes Workflow A.
6. **Incident service (new).** An incident table grouping alerts by user and time window, with states, assignee,
   notes and resolution, driving risk forgiveness on closure.
7. **The employee portal stays separate** (it plays the protected business app), but it should:
   * use server-issued device identity (a cookie or certificate) instead of a typed device ID;
   * drop demo one-click sign-in outside demo builds.
8. **Remove the empty placeholder files**, or implement them, so the structure matches reality.

---

## 9. Recommended final architecture and information architecture

### System architecture

```mermaid
flowchart LR
  subgraph Sources
    LOGS["Activity sources<br/>(CERT replay now; agents/SIEM later)"]
    APPS["Protected apps<br/>(employee portal)"]
  end
  LOGS --> ING["Event ingestion<br/>(Redis stream)"]
  ING --> FEAT["Session builder +<br/>feature extraction"]
  FEAT --> SCORE["Scoring service<br/>time-split IF (+ user-level ranker)"]
  SCORE --> ST[("scores table<br/>model_version, available_at")]
  ST --> ADP["Alert adapter<br/>(calibrated score -> alert)"]
  ADP --> INC["Incident service<br/>group, triage, close"]
  INC --> RISK["Risk engine<br/>(decay, forgive on close)"]
  RISK --> POL["Policy engine<br/>playbooks gated >= 70,<br/>blocking = analyst-confirmed"]
  POL --> ENF["Enforcement + safeguards"]
  ENF --> ADPT["Adapters: mock | OIDC IdP | EDR | proxy"]
  ENF --> AUD[("Audit log<br/>hash chain + external anchor")]
  APPS -->|"authz/check"| PDP["IAM decision point<br/>(login, RBAC/ABAC)"]
  RISK --> PDP
  ENF --> PDP
  IDP["IAM identity service<br/>(employees + operators, OIDC)"] --- PDP
  UI["Single analyst UI (React)"] -->|"REST + WebSocket"| INC
  UI --> ENF
  UI --> AUD
  UI --> EVAL["Evaluation API<br/>(phase2.json)"]
```

### Analyst UI information architecture (single React app)

```
Sign in (SOC operator, IAM-issued; no self-registration)
├── Overview            KPIs from incidents/actions; system health (DB, Redis, scorer lag)
├── Incidents           list (filters, search, assignee, state) → incident detail
│     └── Incident detail: timeline of alerts + evidence (scores, SHAP, rule source),
│         actions with approve/undo, notes, close-with-reason
├── Response            pending approvals (countdowns), action log with undo
├── Access requests     held sign-ins and cross-department holds
├── People              directory → person: risk history chart, sessions, roles,
│                       restrictions, devices, logins, incidents
├── Detection           Evaluation (label-based PR-AUC, chance level, per-scenario),
│                       model versions, score explorer (sessions; not called "alerts")
├── Audit               log viewer + chain verification
└── Settings (admin)    response/authz policy editor, operators, adapters
```

URL routes for each item (deep links), one brand, one sign-out, and "AI score" shown only for model-sourced alerts
(rule and synthetic sources labelled as such).

---

## 10. Dependency-aware roadmap

Each step lists what it depends on. Nothing in a later phase should start before the phases it depends on are done.

**Phase A: make the demo safe and honest** (no dependencies; do first, about 1–2 days)

| Step | Change | Depends on |
|---|---|---|
| A1 | Set `SOC_DEMO_AUTOLOGIN=false`, `IAM_DEMO_ENDPOINTS=false`, a random `SERVICE_API_KEY` and `POSTGRES_PASSWORD`, and a real `SECRET_KEY` (in both the backend and portal `.env`) | n/a |
| A2 | Disable `/api/v1/auth/register`, or force role `user` and apply `RoleChecker` to the legacy routes | n/a |
| A3 | Add attempt limits (Redis counter) on employee login, SOC login and MFA verify | n/a |
| A4 | Fix misleading UI text: U2 (sessions are not alerts), U3 ("no labels"), U4/U5 (AVM0947 "threat", static profiler), U9 ("AI risk score") | n/a |
| A5 | Fix the SOC detail-panel bugs U7 and U8 (row identity after undo, refresh on `action.updated`) | n/a |
| A6 | Clean the demo database (`scripts/reset_iam_demo.py --yes` + replay) **only when you decide to**; it deletes test alerts | A1 (so the reset runs on the final config) |
| A7 | Paper: add the P1/P2/P3 sentences | n/a |

**Phase B: put leak-free detection into the running system** (depends on A)

| Step | Change | Depends on |
|---|---|---|
| B1 | Create a scores table and model-version metadata | n/a |
| B2 | Export the eval pipeline's time-split Isolation Forest (train < 2010-11-01) as the deployed model; load its test-period scores into B1 | B1 |
| B3 | Point the alert adapter and replay at B1 instead of `final_risk_scores.parquet`; recalibrate `risk_to_100` on training scores; set `playbook_min_risk: 70` | B2 |
| B4 | Rerun `soc_e2e`, `policy_replay` and `make_paper_assets` (paper numbers change only where the replay changes) | B3 |

**Phase C: online detection and incidents** (depends on B)

| Step | Change | Depends on |
|---|---|---|
| C1 | Event ingestion endpoint/stream, plus the session builder that reuses the feature code | B1 |
| C2 | Scoring worker: feature vector, then the saved IF, then a B1 row, then the alert adapter | C1, B2 |
| C3 | Incident table and service (grouping, states, assignee, notes, closure), with risk forgiveness on close | B3 |
| C4 | Risk history table (per change), and undo optionally forgiving risk | C3 |

**Phase D: consolidate the UIs and identity** (depends on A; best after C3 so the UI is built on incidents)

| Step | Change | Depends on |
|---|---|---|
| D1 | IAM issues tokens for operators to the React app; retire the legacy auth and `users` table | A2 |
| D2 | Port the SOC console views into React routes (IA in §9); remove the iframe and the double sign-in | D1, C3 |
| D3 | Evaluation page reads `phase2.json`; retire `dashboard/index.html` and `reports/*` views | D2 |
| D4 | Retire the parquet-backed `/alerts` and `/threats`; delete the empty placeholder files | D2, B3 |
| D5 | Portal: server-issued device identity; demo helpers behind a build flag | A1 |

**Phase E: toward production** (depends on C and D)

* E1: a real OIDC IdP adapter (Keycloak first), since its stub already documents the calls.
* E2: production Docker images (no `--reload`, built frontend), TLS, secrets manager.
* E3: external audit anchoring (periodic hash to write-once storage).
* E4: authz hardening: bind `session_id` to the user, require `device_id`, and step-up for sensitive actions
  regardless of flags (policy option).
* E5: monitoring (scorer lag, queue depth), backups, load tests (including brute-force tests in a safe environment).

**Critical path:**
* For the paper and demo: **A1 → A2 → A4 → A7**.
* For an honest live demo: **A → B1 → B2 → B3 → B4**.
* Everything in C, D and E builds on the B1 scores table.

---

## Honest overall assessment

* **Strongest part: the identity and response layer.** It is real, well tested and correct in the paths I exercised:
  * risk-adaptive sign-in, revocable sessions, RBAC/ABAC with restrictions;
  * staged and two-person enforcement, rate limits, undo;
  * a tamper-evident audit log, with state surviving restarts.
* **The employee portal does what it claims.** In the browser, the bulk-download rule produced an alert, the policy
  blocked the category, and the next download was refused within the same minute.
* **Detection is not online.** It is an offline research pipeline whose honest, leak-free result is weak (best PR-AUC
  0.0070, about 5× chance; session-level insider detection no better than random within 1,000 alerts). The running
  demo is driven by older scores that leak future data and whose top-ranked "threat actor" and all 20 "GraphRAG"
  sessions are benign. GraphRAG is a sentence template and SHAP an offline sample.
* **The paper is largely accurate.** It needs three additions:
  * the demo uses the leaky original scores;
  * security hardening is out of scope, with the demo authentication listed;
  * undo does not reset risk.
* **Several user interfaces contradict the paper:** "no ground-truth labels", "Live Session Threat Profiler",
  "470,591 alert records", "AI risk score" on rule alerts.
* **Security is the urgent gap:**
  * anyone who can reach the backend can create an admin account on the legacy API or get a passwordless SOC admin
    token;
  * nothing limits password or MFA guessing.
  * This is acceptable on a laptop for a supervised demo and unacceptable anywhere else.

**Readiness:**
* **Academic demonstration:** ready after Phase A (about 1–2 days of work).
* **Credible "AI-driven" live system:** needs Phase B at minimum.
* **Production:** needs Phases C to E, plus real data sources and identity-provider integrations. It is a
  substantial further project, not a hardening pass.

---

## Addendum: Phase A implemented (20 November 2026)

Every Phase A step except A6 (cleaning the demo database) is done. A6 deletes alerts and was not run; it waits for
your decision. Nothing was committed to git.

| Step | What changed | Files | Verified |
|---|---|---|---|
| A1 | `SOC_DEMO_AUTOLOGIN=false`, `IAM_DEMO_ENDPOINTS=false`; random `SERVICE_API_KEY` and `SECRET_KEY`; SOC operator (4) and employee (1,000) passwords rotated in the database and stored only in `.env` (`SOC_SEED_PASSWORD`, `ORG_SEED_PASSWORD`); PostgreSQL password rotated (`ALTER USER`, `.env` updated); PostgreSQL and Redis bound to `127.0.0.1`; portal `.env`: new key, `PORTAL_DEMO=false`; `.env.example` documents the new settings | `.env`, `employee_portal/.env`, `docker-compose.yml`, `.env.example` | Live: demo sign-in 404, dev TOTP 404, old service key 401, old published password 401, rotated passwords work, ports on 127.0.0.1 **[RUN]** |
| A2 | Self-registration off by default (`ALLOW_SELF_REGISTRATION`); when on, the role is always `user`; `RoleChecker` now applied: threats, alerts and analytics need `analyst` or `admin`; `GET /api/v1/auth/config`; React hides "Register"; new `scripts/manage_accounts.py` (create, set role, (de)activate, rotate passwords, TOTP enrolment URI). The two audit probe accounts are deactivated (role `user`); `demo@insidershield.com` promoted to `analyst` so the React demo login keeps working; `chet@gmail.com` left as `user` (it will now get 403 on data pages; promote it with the script if it is yours) | `config.py`, `dependencies.py`, `api/v1/{auth,alerts,threats,analytics}.py`, `Login.tsx`, `services/api.ts` | Unit tests plus live 403 **[RUN]**; React login shows "Accounts are created by your administrator" **[BROWSER]** |
| A3 | Attempt limits: 5 failures per account in 15 min, then 429 (employee login, inline TOTP, MFA verify, step-up, SOC login, legacy login); counters in Redis (in-memory fallback); service-key logins not counted; refused attempts audited as `auth.throttled` | `redis/stores.py`, `iam/container.py`, `iam_auth.py`, `soc_auth.py`, `api/v1/auth.py` | 7 new IAM tests plus 1 legacy test; live: 5 × 401 then 429 on all three sign-ins, correct password also refused while blocked **[RUN]** |
| A4 | Text fixes: React "Scored sessions" instead of alert/threat queues; Model Analytics no longer claims there are no labels; agreement is "not evidence"; "Highest-scored users (not confirmed insiders)"; legacy dashboard: "Flagged by all 3 models", "Highest mean anomaly score … not a labelled insider", "OFFLINE SCORES" badges, and the profiler relabelled as **hand-written illustrations**; SOC column "Risk score" | `App.tsx`, `ModelAnalytics.tsx`, `dashboard/index.html`, `dashboard/soc.html` | tsc 0 errors; page text checked **[RUN]** |
| A4 (new finding) | **The legacy "Live Session Threat Profiler" showed four sessions whose IDs do not exist in the scored data, including a "Composite Risk Score 0.954 / CRITICAL THREAT" although the real maximum is 0.690 and CRITICAL never occurs.** It is now labelled as illustrative, with the threat claims removed | `dashboard/index.html` | **[RUN]** (IDs not found in `final_risk_scores.parquet`) |
| A5 | The SOC alert drawer now re-reads the alert after undo, approve and reject, and on every live (WebSocket) update; it keeps keyboard focus. U7 was a misreading (see the U7 row) | `dashboard/soc.html` | **[NOT VERIFIED]** in the browser after the change: signing in would require typing the rotated SOC password into the page. Check it once by undoing an action with the panel open |
| A7 | Paper: the demo replays leaky original-pipeline scores (Section on architecture); undo does not lower risk (safeguard v); new limitation (x) on security hardening | `paper/main.tex`; `AI_ITDPS_Overleaf.zip` rebuilt | `check_manuscript.py` OK (0 pending, 10 todo); no numbers changed |

**Tests:**
* Backend: **181 passed** (170 before plus 11 new). One existing test was made independent of the local `.env`.
* Portal: **28 passed**.
* Live Phase A checks: **15/15** (`results/audit_2026-11-20/phase_a_verification.json`).
* Portal live: sign-in with the rotated password works, one-click sign-in is refused, and a document open is
  allowed through IAM.

**Consequences to know about:**
* **The scripted evaluation runs need the demo flags back on for that run.** `eval/soc_e2e.py`, `eval/soc_latency.py`
  and the replay's MFA answers use demo sign-in or the dev TOTP endpoint, so they stop with a message instead of
  running. Set both flags to `true`, run `docker compose up -d`, run the script, then switch them back. The paper's
  stored results are unchanged.
* **MFA challenges now need a real authenticator app** (`scripts/manage_accounts.py employee-totp-uri USER_ID`).
  IEB0153's risk from the audit test (65) makes her next sign-in ask for MFA.
* **Two accounts are throttled for 15 minutes** by the verification run: `admin1` and AAL0706. They unblock by
  themselves.
* **Where the old values are:** backups of the old `.env` files are in the session scratchpad, outside the project, so
  they are not packaged into the evidence ZIP. The old values were demo defaults and no longer work, except
  `SECRET_KEY`, which was replaced.

Still open from the audit, and not part of Phase A:
* Redis has no password (now reachable only from this machine).
* The backend (8000) and frontend (5173) are still published on all interfaces.
* Phases B–E.
