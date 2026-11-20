# IAM + Automated Prevention Layer — Architecture Proposal

Status: **DRAFT — awaiting approval before implementation.**

## 1. Placement decision

The IAM layer is built as a new bounded context **inside the existing FastAPI backend**
(`backend/app`), following the same Clean Architecture layers (domain → application →
infrastructure → presentation). Nothing existing is deleted or rebuilt.

Why not a separate microservice:
- The backend already owns JWT auth, the `users`/`roles` tables, Alembic, structlog and
  the Docker stack. A second service would duplicate all of it for no demo benefit.
- One process means the policy engine, authz checks and WebSocket hub share the same
  Redis/DB connections and transactions (simpler to make actions + audit atomic).
- The boundary is still clean: everything IAM lives under `iam/` sub-packages and talks
  to enforcement only through the `EnforcementAdapter` interface, so it can be split
  out later.

Two identity populations are kept strictly separate:

| Population | Table | Who | Logs in to |
|---|---|---|---|
| SOC operators | existing `users` + `roles` (extended) | analysts, leads, admins | the SOC dashboard |
| Organisation identities | new `org_users` | CERT employees (seeded from LDAP) | simulated corporate apps via `/iam/auth/login` |

New live SOC endpoints are mounted under `/api/v1/soc/*` so they don't collide with the
existing parquet-backed `/api/v1/alerts` and `/api/v1/threats` (which stay as the
historical/forensics view).

## 2. Architecture

```mermaid
flowchart LR
  subgraph SRC["Event sources"]
    CERT[("CERT r4.2/r6.2 CSVs<br/>LDAP · logon · device · file · http · email")]
    REPLAY["scripts/replay_cert_stream.py<br/>time-ordered event replay"]
    SIMAPP["Simulated corporate apps<br/>(replay emits logins + authz calls)"]
  end

  subgraph AI["Existing AI layer (unchanged)"]
    MODELS["IF · LSTM · CNN · GNN<br/>+ Fusion engine + SHAP"]
    ADAPT["AlertAdapter<br/>fusion output → IAM alert schema"]
  end

  subgraph API["FastAPI backend"]
    direction TB
    INGEST["POST /soc/ingest/alert"]
    AUTHN["/iam/auth/login · refresh · mfa<br/>RiskAdaptiveLogin"]
    AUTHZ["POST /iam/authz/check<br/>RBAC + ABAC"]
    ACTIONS["/soc/actions/* · /soc/logins/*<br/>/soc/stats · /soc/alerts"]
    WS["WS /soc/ws"]

    RISK["RiskScorer<br/>decaying per-user score"]
    POLICY["PolicyEngine<br/>tiers + playbooks (YAML)"]
    GUARD["Safeguards<br/>rate limit · no self-action ·<br/>two-person rule"]
    ENF["EnforcementService<br/>execute · stage · undo"]
    AUDIT["AuditLog<br/>hash-chained, append-only"]
  end

  subgraph ADP["EnforcementAdapter (swappable)"]
    MOCK["MockAdapter<br/>(DB + Redis state)"]
    KC["KeycloakAdapter / AzureADAdapter (stub)"]
    EDR["EDRAdapter (stub)"]
    PROXY["ProxyFirewallAdapter (stub)"]
  end

  subgraph DATA["State"]
    PG[("PostgreSQL<br/>identities · roles · policies ·<br/>alerts · actions · feedback · audit")]
    RD[("Redis<br/>sessions · pending queue ·<br/>risk scores · pub/sub · rate limits")]
  end

  DASH["SOC dashboard<br/>Alerts · Prevention · Login approval"]
  WORKER["Background workers<br/>pending-login expiry (10 min) ·<br/>JIT role expiry · Redis stream consumer"]

  CERT --> REPLAY --> MODELS --> ADAPT --> INGEST
  REPLAY --> SIMAPP
  SIMAPP --> AUTHN
  SIMAPP --> AUTHZ

  INGEST --> RISK --> POLICY --> GUARD
  GUARD -- automatic --> ENF
  GUARD -- needs analyst --> RD
  AUTHN --> RISK
  AUTHZ --> RISK
  AUTHN -- held login --> RD
  ACTIONS --> GUARD
  ENF --> MOCK
  ENF -.-> KC & EDR & PROXY
  MOCK --> PG & RD

  INGEST & AUTHN & AUTHZ & ENF & ACTIONS --> AUDIT --> PG
  ENF & INGEST & AUTHN --> RD
  RD -- pub/sub --> WS --> DASH
  DASH -- JWT (soc_analyst / soc_lead / admin) --> ACTIONS
  WORKER --> RD & PG
```

### Alert → response sequence

```mermaid
sequenceDiagram
  participant M as AI models
  participant I as /soc/ingest/alert
  participant R as RiskScorer (Redis)
  participant P as PolicyEngine (YAML)
  participant G as Safeguards
  participant E as EnforcementService
  participant A as MockAdapter
  participant L as AuditLog
  participant W as /soc/ws
  M->>I: alert {user, threat_type, severity, risk_score, ...}
  I->>R: update decayed user risk
  I->>P: evaluate(alert, user_risk, identity)
  P-->>I: matched tier + playbook → planned actions
  I->>G: check rate limit, two-person, self-action
  alt automatic action (e.g. risk 85–94)
    G->>E: execute(action)
    E->>A: apply (store previous_state)
    E->>L: append(hash-chained)
  else destructive / exec account (e.g. suspend)
    G->>E: stage as PENDING (countdown)
    E->>L: append(pending)
  end
  E->>W: publish action / alert / pending item
```

## 3. Folder structure (new files only — existing tree unchanged)

```
backend/
  app/
    domain/
      models/iam/
        identity.py          # OrgUser, AccountState enum, Device, Baseline
        session.py           # IamSession, TokenClaims, MfaState
        login.py             # LoginContext, LoginDecision (allow|step_up|hold|deny), PendingLogin
        authz.py             # AuthzRequest/Decision, Permission, AbacCondition
        policy.py            # RiskTier, Playbook, PlannedAction
        action.py            # EnforcementAction, ActionType, ActionStatus, Approval
        soc_alert.py         # IngestAlert schema (the model→IAM contract)
        audit.py             # AuditEntry
        feedback.py          # FalsePositiveFeedback
      exceptions/iam.py
    application/
      interfaces/
        enforcement_adapter.py   # ABC: terminate_sessions, suspend, force_mfa, block_device, ...
        session_store.py         # ABC over Redis sessions
        event_bus.py             # ABC over Redis pub/sub
        iam_repositories.py      # identity, action, alert, audit, feedback repos
      use_cases/iam/
        authenticate.py          # login, refresh, TOTP verify
        risk_adaptive_login.py   # new country, impossible travel, new device, hours, risk
        authorize.py             # RBAC + ABAC evaluation + JIT elevation
        risk_scoring.py          # exponential-decay rolling risk
        policy_engine.py         # YAML tiers + per-threat playbooks → PlannedAction[]
        safeguards.py            # rate limit, self-action block, two-person rule
        enforcement.py           # execute / stage / approve / undo
        ingest_alert.py          # orchestrates the alert pipeline
        login_approvals.py       # approve / deny / auto-expire held logins
        stats.py                 # KPI cards
        audit.py                 # append + verify chain
    infrastructure/
      iam/
        cert_ldap_parser.py      # LDAP monthly files → org_users (+ terminations)
        baseline_builder.py      # logon.csv → work hours, known PCs
        geo.py                   # synthetic office/IP geo + haversine speed check
        totp.py                  # pyotp wrapper
        policy_loader.py         # YAML load + validation (pydantic)
      enforcement/
        mock_adapter.py
        keycloak_adapter.py      # stub
        azure_ad_adapter.py      # stub
        edr_adapter.py           # stub
        proxy_firewall_adapter.py# stub
        factory.py               # ENFORCEMENT_ADAPTER=mock|keycloak|...
      redis/
        client.py
        session_store.py
        pending_queue.py
        event_bus.py
        rate_limiter.py
        risk_store.py
      database/
        iam_models.py            # SQLAlchemy models for all IAM tables
        repositories/iam/*.py
      audit/hash_chain.py
      workers/
        approval_expiry.py       # auto-deny held logins after 10 min
        jit_expiry.py            # revoke expired elevations
        alert_stream_consumer.py # optional Redis Streams consumer (Kafka stub)
    presentation/api/v1/
      iam/   auth.py  authz.py  identities.py  mfa.py
      soc/   ingest.py  alerts.py  actions.py  logins.py  stats.py  feedback.py  audit.py  ws.py
    policies/
      response_policy.yaml       # risk tiers + per-threat playbooks + safeguards
      authz_policy.yaml          # roles → permissions, ABAC rules, resource groups
  alembic/versions/
    0002_soc_roles_and_mfa.py    # extend SOC users: soc_analyst/soc_lead/admin, TOTP secret
    0003_iam_schema.py           # all IAM tables below
  tests/iam/
    test_policy_tiers.py
    test_impossible_travel.py
    test_session_revocation.py
    test_undo.py
    test_two_person_rule.py
    test_hash_chain.py
scripts/
  seed_iam_from_cert.py          # LDAP + logon → identities, roles, baselines, devices
  replay_cert_stream.py          # time-ordered replay → models → /soc/ingest + simulated logins
docs/
  IAM_ARCHITECTURE.md            # this file
  IAM_DEMO_SCRIPT.md             # 5-minute review demo
docker-compose.yml               # + redis, + iam-worker service
.env.example                     # + REDIS_URL, ENFORCEMENT_ADAPTER, POLICY_PATH, ...
```

## 4. Database tables (new)

| Table | Purpose |
|---|---|
| `org_users` | CERT identities: user_id, name, email, role, department, functional_unit, supervisor, employment_status, termination_date, account_state, is_privileged |
| `org_roles`, `org_user_roles` | RBAC roles; `org_user_roles.expires_at` for JIT elevation |
| `resource_groups`, `resources` | department-scoped groups (e.g. `finance.payroll`, `it.db`, `removable_media`, `cloud_upload`) |
| `devices` | PCs, owner, trust level, `blocked` flag |
| `user_baselines` | normal hours window, known devices, home location(s) |
| `login_attempts` | every login with geo/device/context, decision, reasons, pending status, resolver |
| `soc_alerts` | live ingested alerts + status (new/acknowledged/actioned/false_positive) |
| `user_restrictions` | active restrictions (blocked categories, time-based deny, step-up flags) |
| `enforcement_actions` | type, target, status (pending/executed/undone/rejected/expired), automatic?, policy rule, `previous_state` JSONB, alert_id |
| `action_approvals` | approver, decision, timestamp (two-person rule = 2 distinct approvers) |
| `authz_decisions` | every `/authz/check` with result + reason |
| `fp_feedback` | alert features + label for retraining |
| `audit_log` | append-only, `prev_hash` + `hash` (SHA-256 over canonical JSON); DB trigger blocks UPDATE/DELETE |

Redis keys: `sess:{sid}` (hash, TTL), `user_sessions:{uid}` (set), `pending_login:{id}` (TTL 600s),
`risk:{uid}` (score + last_ts), `ratelimit:auto_actions` (sliding window), channel `soc.events`.

## 5. Data gaps in CERT that need simulation

CERT has **no IP addresses, countries or geo data**. To support "new country" and "impossible
travel" the seeder assigns each user a home office (city + lat/lon) by functional unit and an
IP range per office; the replay script injects travel anomalies (e.g. a VPN login from another
country 30 min after an office logon) for the insider-scenario users from the answers file.
This is clearly labelled as synthetic in the README.

## 6. Dashboard integration (from `soc_dashboard.html`)

The dashboard is a single static file (vanilla JS, no login, 5 s polling, `API_BASE=http://localhost:5000`,
Flask-style endpoints). Demo mode is triggered when `GET /api/alerts` or `/api/activity` fails.
"Actions taken" is `S.log.length`, a **client-side array** that is only appended on a click and is lost on reload,
so it can never reflect server-side or automatic actions. The backend will serve it from `/soc/stats`.

### Contract gaps vs. the requested design

| Dashboard today | Needed | Plan |
|---|---|---|
| No login; hard-coded `ANALYST:'analyst.jonna'` | SOC login, roles | Login overlay → JWT; analyst identity comes from the token, never from the request body |
| Polling every 5 s | WebSocket push | Add `/soc/ws`; keep polling as fallback |
| Actions: `terminate_session, suspend_account, require_mfa, block_device, dismiss` | Same, plus undo, pending confirmation, two-person | Accept these names as aliases of the new action types; add Undo button + countdown to Prevention |
| Alert status `open / contained / dismissed` | Richer lifecycle | Backend keeps its own states and returns the dashboard's three as a derived `status` |
| No pending-suspension UI | Auto-suspend must wait for analyst/lead | New "Pending confirmation" list with countdown in Prevention |
| `decision: pending/approved/denied/null`, no timeout display | 10-min auto-deny | Add `expires_at`; show countdown |
| Numeric alert ids, demo users like `a.mehta` | CERT user ids | Live data uses CERT ids (e.g. `AVM0947`) |

### Approach
1. Backend exposes compatibility routes with the exact shapes above (`GET /api/alerts`, `GET /api/activity`,
   `POST /api/alerts/{id}/action`, `POST /api/activity/{id}/decision`) as thin aliases onto the `/soc/*` use cases,
   so the file works by changing only `API_BASE`. Auth is required on all of them.
2. I then edit the dashboard's API layer: JWT login, WebSocket, server-driven KPIs, undo, pending list.
3. FastAPI serves the file same-origin (e.g. `/soc`), so no CORS issue when opened from disk is relevant.

## 7. As built (differences from the proposal above)

* SOC operators have their own `soc_operators` table (not an extension of the existing `users`/`roles` tables), so
  the existing `/api/v1/auth` flow and its `RoleName` enum are untouched. Operators carry `org_user_id` to link them to
  their own employee identity (self-action block).
* No separate worker container: the sweeper (held-login auto-deny, staged-action expiry, JIT expiry, lock expiry) and
  the optional Redis-stream alert consumer run inside the API process (`IamRuntime.start_workers`).
* `org_roles` and `resource_groups` tables were dropped: base roles come from the YAML `role_mapping` (so policy edits
  apply immediately) and resource groups from the YAML resource registry. Only grants with an expiry (`org_user_roles`)
  are stored.
* `access_events` holds both login attempts and held application actions, so one queue feeds the approval tab.
* Alert -> policy goes through `alert_adapter.py`, which maps the existing fusion output to the IAM contract.
* Extra endpoints beyond the brief: `/soc/actions/{id}/approve|reject`, `/soc/actions/pending`, `/soc/activity`,
  `/soc/audit`, `/soc/audit/verify`, `/soc/policy`, `/soc/feedback`, `/iam/authz/elevate`, and `/api/alerts|activity`
  aliases that match the original dashboard's contract.
