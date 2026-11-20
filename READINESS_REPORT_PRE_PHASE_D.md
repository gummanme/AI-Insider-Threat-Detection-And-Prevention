# AI-ITDPS readiness report before Phase D (20 November 2026)

This is a read-only inspection after Phases A, B, C1/C2, C3 and C4. Nothing was modified. The only side effects are
SOC sign-in entries in the audit log from the API checks.

**Evidence markers:**
* **[RUN]**: executed today.
* **[LIVE]**: queried from the running stack.
* **[CODE]**: read in source.

## 1. Health snapshot

| Check | Result |
|---|---|
| Backend tests | **209 passed** [RUN] |
| Employee-portal tests | **28 passed** [RUN] |
| React type check (`tsc --noEmit`) | 0 errors [RUN] |
| SOC console and legacy dashboard scripts | parse [RUN] |
| Manuscript checker | OK; 0 pending, 10 author TODOs [RUN] |
| Containers | backend, postgres, redis healthy; **frontend reported unhealthy, but it serves pages (HTTP 200 from the host)** [LIVE] |
| Detection mode | `shadow`, model `if_nopsych-v1`, 0 open builder sessions [LIVE] |
| Audit chain | verifies (last checked at 1,486 entries) [LIVE] |
| Git | **nothing committed**: 30 modified and 74 untracked files across Phases A–C4 [RUN] |

## 2. Findings

Severity: **High** means it breaks a workflow, misleads a decision or risks losing work. **Medium** means it is
incomplete or inconsistent. **Low** means cosmetic or operational.

### High

| # | Finding | Evidence |
|---|---|---|
| H1 | **No work since 17 November is committed to git.** That covers Phase A hardening, the shadow detection, online sessions, incidents and risk history. A disk or volume failure, or an accidental checkout, would lose it. The C: disk incident today showed the risk is real | `git status`: 30 modified, 74 untracked [RUN] |
| H2 | **SOC KPIs count test-generated alerts.** "Open alerts 86" includes 56 test alerts; Incidents shows only the 5 genuine cases; the Prevention badge (86) adds open alerts and pending actions. The two views disagree, and the headline number is mostly test data | `/soc/stats` `open_alerts: 86`; alerts by model: 52 `soc_latency`, 2 `soc_e2e`, 1 `audit_probe`, 1 audit portal test [LIVE]; `stats.py` has no test-data filter [CODE] |
| H3 | **Alert status never follows the incident.** All 86 alerts are `open`, and resolving or closing an incident leaves its alerts open, so "Open alerts" can only fall through per-alert actions. Analysts must close the same case twice | alert status: 86 open [LIVE]; `application/incidents.py` changes only incidents (by design, Phase C3) [CODE] |
| H4 | **Expired account locks leave the account `restricted`.** AMJ0297's 30-minute lock (29 Oct) expired and its restriction was deactivated, but `account_state` stayed `restricted`, so the "accounts restricted" KPI shows 1. The sweeper deactivates restrictions but does not restore the state | `user_restrictions` id 41 `active=f`, expired 2026-10-29 21:37; `org_users` AMJ0297 `restricted` [LIVE]; `runtime.py` sweep sets only `row.active = False` [CODE] |
| H5 | **The analyst-facing detection views still show the old, leaky model.** The React Dashboard, Threats, Alerts, Model Analytics and GraphRAG pages read `final_risk_scores.parquet` and `reports/*.json` (original pipeline, future leakage). The leak-free shadow model is visible only through the API; the SOC console has **no** detection or shadow view | `services/api.ts` calls only `/analytics/models`, `/threats`, `/alerts` [CODE]; `soc.html` has no detection/shadow code [RUN] |

### Medium

| # | Finding | Evidence |
|---|---|---|
| M1 | **The shadow summary double-counts by default.** Without a `source` filter it adds the processed-session and raw-event replays of the same sessions: 342,086 sessions / 7,210 would-alerts instead of 171,043 / 3,605, and its "top users" are computed over the duplicates | `/detection/shadow/summary` vs `?source=cert_replay` [LIVE] |
| M2 | **Two sign-ins for one analyst.** The React app (legacy `users` table, e-mail) embeds the SOC console (SOC operators) in an iframe with its own login, now that demo auto-login is off. There are two sessions, two sign-outs and two account stores | Phase A; `SocConsole.tsx` iframe [CODE] |
| M3 | **The alert panel does not link to its incident**, and the incident panel cannot respond to its alerts (no bulk contain or false-positive) | `drawerHtml` has no incident reference [RUN] |
| M4 | **Incident resolutions are not used.** A `false_positive` resolution does not create `fp_feedback`, does not lower risk and does not reach detection; the label is lost for model evaluation | `application/incidents.py` [CODE] |
| M5 | **Undo still leaves the rolling risk unchanged** (audit finding R4), so after an undo the user still faces MFA at sign-in. It is now visible in the risk history, but unchanged | Phase C4 history; `enforcement.undo` [CODE] |
| M6 | **Test data still shapes live state.** BWP0202's current risk (73.5) comes only from test alerts, and the 56 test alerts remain in queues. The clean-up is deferred by your decision; the classifier also hard-codes alert id 181 | C4 history; `domain/detection/test_data.py` [CODE] |
| M7 | **Scripted evaluation no longer runs as is.** `eval/soc_e2e.py` and `eval/soc_latency.py` need the demo flags that Phase A turned off, so the paper's e2e and latency evidence cannot be re-generated without temporarily weakening security | Phase A notes; scripts call `/auth/demo-login` [CODE] |
| M8 | **The evidence ZIP and paper predate Phases A–C4.** The ZIP is from 17 Nov. The paper describes neither the hardening nor shadow detection, online sessions, incidents or risk history (its claims remain true, but the newest validated results are missing) | ZIP timestamp [RUN]; `main.tex` [CODE] |
| M9 | **The response policy still runs playbooks at any risk** (`playbook_min_risk` not set, i.e. 0); the replay showed this causes most false restrictions. Kept deliberately for the portal demo, but it is the main driver of the 82 innocent restrictions in the shadow "would have done" figures | `/soc/policy` [LIVE]; Phase B validation |
| M10 | **No shadow-score retention or monitoring.** `shadow_scores` holds 342,086 rows with no retention policy, and there are no model-health metrics (score drift, alert-rate drift, scoring latency, builder backlog) | [CODE]/[LIVE] |
| M11 | **Device and session trust remain caller-asserted** (audit S5/S6): the portal takes the device ID from the sign-in form, and authz does not bind `session_id` to the user | unchanged since the audit [CODE] |

### Low

| # | Finding | Evidence |
|---|---|---|
| L1 | **The frontend health check probably reports a false failure.** `wget http://localhost:5173` inside the container is refused while Vite serves on `0.0.0.0` and the host gets 200. The likely cause is `localhost` resolving to IPv6 in the container (not confirmed) | health log; host curl 200 [LIVE] |
| L2 | **Four UIs and three brands remain:** InsiderShield (React), SOC Console, SENTINEL-AI (legacy `/`), DTAA Workspace (portal). The legacy dashboard is static and now labelled honestly, but still served | [CODE] |
| L3 | **Development-only runtime:** `uvicorn --reload`, bind-mounted source, the Vite dev server, Redis without a password (bound to 127.0.0.1), backend and frontend on all interfaces | `docker-compose.yml` [CODE] |
| L4 | **Docker's disk image is still on C:**, which filled up today; the Downloads folder on C: is 82 GB | [RUN] |
| L5 | **The risk-history backfill wrote no audit entry** (live changes are audited) | C4 |
| L6 | **Pages are wider than the viewport at 800 px** (KPI rows, the SOC header) | browser, earlier phases |

### What works well (verified)

* **Detection:**
  * the leak-free detector reproduces the paper exactly through the live API;
  * online sessions from raw events equal the offline sessions (171,043 / 171,043);
  * shadow scoring is isolated from prevention.
* **Prevention:** risk, policy, enforcement, undo, approvals and the hash-chained audit work end to end and survive
  restarts and an unclean shutdown (PostgreSQL WAL recovery was clean today).
* **Phase A controls hold:** attempt limits, no demo shortcuts, closed registration, rotated secrets.
* **Incidents and risk history work**, are audited, and never change risk or enforcement.

## 3. Readiness

| Purpose | Status | Blocking items |
|---|---|---|
| Supervised academic demo (local) | **Ready, with caveats** | H2 (explain or filter test alerts), H4 (stale "restricted" KPI); demo through the SOC console, not the React detection pages (H5) |
| Paper and evidence submission | **Nearly ready** | M8 (decide whether to report Phases B–C4), M7 (reproducibility of e2e/latency), the 10 author TODOs |
| Analyst pilot (shadow) | **Not ready** | H5, M1, M2, M3, M10 |
| Acting on model output (prevention) | **Not ready, by evidence** | 99.7% of shadow would-alerts are false positives; M9; needs user-level ranking and analyst confirmation first |
| Production | **Not ready** | L3, M11, real data sources and identity-provider adapters, H1 |

## 4. Recommended architecture for a unified SOC experience

### Principles
1. **One analyst application, one sign-in, one source of truth per concept.** Alerts live only in `soc_alerts`,
   cases in `incidents`, model output in `shadow_scores` and model versions, and risk in Redis plus `risk_history`.
2. **The React app becomes the shell.** The SOC console's views are ported into React routes; the iframe, the legacy
   e-mail login and the legacy `users` table are retired.
3. **Read models for the UI.** The backend exposes view-shaped endpoints (KPIs, queues, case files) that apply
   test-data and source filters on the server, so no screen can show test data or double counts by accident.
4. **Prevention stays behind analyst confirmation.** The UI shows model output as evidence and recommendations; it
   never executes from a model score.

### Target structure

```mermaid
flowchart LR
  subgraph Browser["Single React SOC app (one brand, one sign-in)"]
    R1[Overview] --- R2[Incidents] --- R3[Alerts] --- R4[Response] --- R5[People] --- R6[Detection] --- R7[Audit] --- R8[Admin]
  end
  Browser -->|"OIDC-style tokens from IAM (SOC operators)"| GW["FastAPI: /api/v1"]
  GW --> V["SOC read models: /soc/overview, /soc/queues, /soc/cases/{id}<br/>(server-side test-data and source filters)"]
  GW --> INC["Incident service (C3)"]
  GW --> ENF["Enforcement and approvals (A)"]
  GW --> RH["Risk + history (C4)"]
  GW --> DET["Detection: model registry, shadow scores, sessions (B, C1/C2)"]
  GW --> AUD["Audit log + verify"]
  WS["WebSocket /soc/ws"] --> Browser
  INC & ENF & RH & DET --> WS
  PORTAL["Employee portal (protected app)"] -->|"authz/check, login"| GW
  COLLECT["Activity collector (CERT replay now; agent/SIEM later)"] -->|"/detection/events"| DET
```

### Information architecture (single app)

| Route | Content | Built from |
|---|---|---|
| `/overview` | KPIs that exclude test data by default (with a visible toggle): active incidents, unassigned, critical alerts, pending approvals, restricted/suspended accounts, shadow would-alert rate, model status | new `/soc/overview` |
| `/incidents`, `/incidents/:id` | Case queue; case file = timeline, alerts, risk chart, model evidence (score, calibrated risk, top features), actions with approve/undo, notes, resolve/close; **resolution propagates** to the alerts (contained/dismissed) and, for a false positive, to `fp_feedback` | C3 + new bulk endpoints |
| `/alerts` | Raw alert stream (filterable; test data hidden by default); each alert links to its incident | `/soc/alerts` + incident id |
| `/response` | Pending approvals with countdowns, action log, undo | existing |
| `/access` | Held sign-ins and cross-department holds | existing |
| `/people`, `/people/:id` | Directory; profile with risk history (C4), sessions, roles, restrictions, devices, incidents | existing + C4 |
| `/detection` | Model registry and evidence (manifest metrics, parity checks); shadow summary (**source-filtered**); score explorer; scorer and builder health; label-based evaluation (`phase2.json`) | B, C1/C2 |
| `/audit` | Log viewer and chain verification | existing |
| `/admin` | Policies (response/authz), operators, detection mode (read-only `shadow`) | existing |

Deep links for every route, one sign-out, and the source of every number labelled (model, rule, synthetic, test).

### Retire or replace

* **React** Dashboard, Threats, Alerts, GraphRAG and Model Analytics on the leaky parquet: replace with `/detection`.
  Keep the GraphRAG-style template only as "evidence summary" in the case file.
* **`dashboard/index.html`** (legacy static page), **`soc_dashboard_original.html`**, and the iframe: retire.
* **Legacy `/api/v1/auth`, `/threats`, `/alerts` and the `users` table:** retire once the React app signs in through
  IAM.

## 5. Dependency-ordered plan for Phase D

| Step | Work | Depends on | Fixes |
|---|---|---|---|
| D0 | **Commit Phases A–C4 to a branch** (no push needed) and move Docker's disk image to E: | n/a | H1, L4 |
| D1 | Server read models with test-data and source filters: `/soc/overview`, stats excluding test data, shadow summary defaulting to one source | D0 | H2, M1 |
| D2 | Fix the sweeper so expired locks restore `account_state`; add an alert↔incident link to the alert API; incident resolution optionally sets the alert status and records FP feedback (audited, no risk change unless an analyst asks) | D0 | H3, H4, M3, M4 |
| D3 | React signs in with SOC operator tokens from IAM; retire legacy auth for the SOC app | D0 | M2 |
| D4 | Port the SOC console views into React routes (IA above); remove the iframe | D1, D2, D3 | M2, L2, L6 |
| D5 | `/detection` route on the shadow model; retire the leaky-parquet pages and the legacy dashboard | D1, D4 | H5, L2 |
| D6 | Model monitoring (rates, drift, latency, backlog) and shadow-score retention | D5 | M10 |
| D7 | Test-mode run profile for `soc_e2e`/`soc_latency` that does not weaken the normal configuration (for example a dedicated test operator plus a test-only service key) | D0 | M7 |
| Parallel | Paper and evidence: decide whether to add Phases B–C4; rebuild the evidence ZIP | after D0 | M8 |
| Later (needs your decision) | Clean-up of test records; `playbook_min_risk: 70`; risk forgiveness on undo/FP resolution; device/session binding (M11); production runtime (L3) | n/a | M5, M6, M9, M11, L3 |

---

## Progress

**D0 (done, 2026-11-20):**
* Branch `phase-a-to-c4`, commit `d953cdd` (332 files).
* Docker's data disk moved to `E:\DockerDesktopWSL`.
* Logical and physical backups are in `db_backups/`.
* All 17 fingerprinted tables and the Redis risk scores are identical after the move.

**D1 (done, not committed):** server-side read models with the test-data rule applied on the server.

| Change | Live result |
|---|---|
| `/soc/stats` excludes test-generated alerts and their actions by default (`include_test=true` for everything) and reports `test_data` | open alerts **30** (86 with test data); critical 0 (1); undone actions 0 (384); `test_data`: 56 test alerts, all open |
| `/soc/alerts`, `/soc/actions/log`, `/soc/actions/pending`, `/api/alerts` hide test data by default; alerts carry `is_test` | alert list 30 (86); action log 16 (400) |
| New `/soc/overview`: one snapshot (alerts by severity, incidents, response, access, detection, audit) | consistent with stats and incidents (30 open, 5 active incidents) |
| `/detection/shadow/summary` reports one source by default (the most recently scored), lists `available_sources`, and flags `double_counting_possible` for `source=all` | default `event_replay` 171,043 / 3,605; `all` 342,086 flagged |

**Rule change:** the `pytest` fixture model is no longer counted as test data. No live alert uses it; in the test-suite
it stands in for genuine alerts.

**Tests:** 212 backend tests pass (3 new in `test_read_models.py`).

**Data:** no database record was changed. The SOC console needs no code change; its KPI cards, alert list and
Prevention badge now receive the filtered numbers.

**Still open for D2:** H3 (alert status follows incident), H4 (`accounts_restricted` is still 1 because of the stale
AMJ0297 state), M3 (alert ↔ incident link), M4 (incident false-positive feedback).

**Note:** Docker Desktop stopped by itself once during D1 (no error logged; PostgreSQL ran a short crash recovery).
After a restart, all 17 tables still matched the post-move fingerprint.

**D2 (done, not committed):**

**What changed:**
* **Expired locks restore the account state.** The sweeper returns an account from `restricted` to its previous state
  only when every action that set `restricted` is an account lock whose restrictions have all expired. An active
  `restrict_resources`, an unexpired lock, a suspension or an unknown cause leaves the account unchanged. The step is
  idempotent and audited (`enforcement.lock_expired`); the lock action keeps status `executed` and gains a
  `lock_expired_state_restored_at` note.
* **Alerts carry `incident_id`** in `/soc/alerts`, `/soc/alerts/{id}`, `/api/alerts` and the incident detail.
* **Resolving an incident propagates to its OPEN alerts** and records model feedback:

  | Resolution | Alert status | Feedback label |
  |---|---|---|
  | true positive | contained | none |
  | false positive | dismissed | `false_positive` |
  | benign | dismissed | `benign` |
  | duplicate | dismissed | none |
  | inconclusive | unchanged | none |

* **The resolution never changes risk or enforcement.** Feedback is not duplicated per alert and label. A second
  resolution is refused (409). Reopening puts back the alert statuses the resolution changed and keeps the feedback as
  history. Everything is recorded on the incident timeline and in the audit log.

**Tests:** 228 backend tests pass (16 new in `test_d2_lifecycle.py`). One C3 test was updated, because resolving now
intentionally sets the alert status.

**Live effect:**
* As soon as the code was saved (the backend auto-reloads), the sweeper restored **AMJ0297** from `restricted` to
  `active` (18:15:05, audit seq 2760). It is the only account changed: recomputing with AMJ0297 as `restricted`
  reproduces the pre-D0 `org_users` fingerprint exactly.
* `accounts_restricted` is now 0. All 30 genuine alerts link to their incidents; none of the 56 test alerts does.
* No incident was resolved on the live system.
* Backup after D2: `db_backups/2026-11-20_post_d2/`.

**Audit-chain finding (not caused by D2, not changed):** `/soc/audit/verify` now reports
`gap in sequence (row deleted?)` at seq 2759, because entry 2726 is followed by 2759. Investigation shows:
* entry 2759 stores entry 2726's hash as its `prev_hash`;
* the whole chain has **0 hash-link breaks** and exactly one gap of 32;
* PostgreSQL logged "not properly shut down; automatic recovery" at 18:05:00, from the unexpected Docker stop. After a
  crash PostgreSQL skips up to 32 pre-allocated sequence values.

So **no entry is missing**; the verifier's strict seq-gap rule produces a false alarm after a crash.

**Proposed fix (needs your approval):** report gaps separately and judge integrity on the hash links, which already
detect any deletion. It changes audit-verification semantics, so it was not made as part of D2.

**Audit verifier fix (done, not committed):** `AuditService.verify_chain` no longer fails on a gap in sequence
*numbers* alone.

**What still makes the chain invalid:**
* sequence numbers that are not strictly increasing;
* a first entry that does not link to the genesis hash;
* an entry whose `prev_hash` is not the hash of the preceding **existing** entry (deleted, inserted, reordered, or
  rewritten together with its own hash);
* content that does not reproduce its hash (any edited entry, including the last).

**What is reported:**
* every gap, in `sequence_gaps`;
* `first_seq`, `last_seq` and `head_hash`, so the chain head can be compared with an external copy. Deleting the
  newest entries cannot be seen from inside the table, as before.

**Tests:** 240 backend tests pass (12 new in `test_audit_sequence_gaps.py`):
* a valid chain, a valid chain with a gap, several gaps;
* a deleted middle entry, including one next to a legitimate gap;
* modified middle and final entries;
* a broken `prev_hash` with the row's own hash recomputed;
* removed first entries and reordered entries;
* the verify endpoint.

The existing deletion test now asserts detection through the hash link instead of the numbering.

**Live, verified read-only** (`SET TRANSACTION READ ONLY`, entry count unchanged): `ok=True`, 1,492 entries checked
(seq 1238–2761), one reported gap 2726 → 2759 (32 numbers). No audit entry, sequence or record was modified.
