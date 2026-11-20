# IAM + Automated Prevention Layer

Identity & access management and automated response for the AI Insider Threat Detection System.
It sits behind the existing detection models: model output goes in, identities, sessions, access
decisions and prevention actions come out, and the SOC dashboard shows all of it live.

```
CERT r4.2 ──► models (IF/LSTM/GNN/CNN + fusion) ──► AlertAdapter ──► POST /soc/ingest/alert
                                                                          │
   simulated apps ──► /iam/auth/login  /iam/authz/check                   ▼
                          │                         RiskScorer (decaying, Redis) ─► PolicyEngine (YAML)
                          ▼                                                          │ tiers + playbooks
          risk-adaptive login · RBAC/ABAC ◄── restrictions ◄── EnforcementService ◄───┘
                          │                         │  safeguards: rate limit · 2-person · no self-action
                          ▼                         ▼
                 held logins queue          EnforcementAdapter (Mock | Keycloak | Azure AD | EDR | Proxy stubs)
                          │                         │
                          └────────► audit log (SHA-256 hash chain) ──► WebSocket /soc/ws ──► SOC dashboard
```

Full diagrams and design rationale: [IAM_ARCHITECTURE.md](IAM_ARCHITECTURE.md).

## What is where

| Area | Code |
|---|---|
| Domain enums / contracts | `backend/app/domain/iam/` |
| Pure logic (risk decay, policy engine, login risk, authz engine, audit chain) | `backend/app/application/iam/` |
| Services (login, authz, ingest, enforcement, approvals) | `backend/app/application/iam/` |
| DB models, Redis stores, container/unit-of-work, adapters, seeding | `backend/app/infrastructure/iam/`, `.../redis/`, `.../enforcement/` |
| HTTP + WebSocket | `backend/app/presentation/api/v1/iam/` |
| Policies (edit these) | `backend/app/policies/response_policy.yaml`, `authz_policy.yaml` |
| Migration | `backend/alembic/versions/0002_iam_prevention_schema.py` |
| Scripts | `scripts/seed_iam_from_cert.py`, `scripts/replay_cert_stream.py` |
| Identity & access tab (backend) | `backend/app/application/iam/identity.py`, `.../presentation/api/v1/iam/identity.py` |
| SOC console (React sidebar entry **SOC OPERATIONS → SOC Console**) | `frontend/src/pages/SocConsole.tsx` embeds `dashboard/soc.html` (served at `/soc`); the untouched original is `dashboard/soc_dashboard_original.html` |
| Tests | `backend/tests/iam/` |

Decisions worth knowing:

* **Two identity populations.** CERT employees live in `org_users` (they log in to the simulated apps);
  SOC staff live in `soc_operators` (they log in to the dashboard). Analysts are linked to an employee
  identity so "analysts cannot act on their own account" is enforceable. The existing `/api/v1/auth` and
  `users` table are untouched.
* **Redis holds live state** (sessions, rolling risk, pending queue, rate limit, pub/sub). Deleting
  `sess:{id}` revokes a token instantly even though the JWT is still unexpired.
* **All writes go through one unit of work** (`IamContainer.write()`): one writer per process (so the audit
  chain cannot fork), one commit, dashboard events published only after the commit. PostgreSQL also takes an
  advisory lock for multi-worker deployments.
* **Workers run inside the API process** (a 5 s sweeper: auto-deny of held logins, expiry of staged actions,
  JIT role expiry, login-lock expiry). A separate worker container was not needed for the prototype.

## Setup

### Docker (PostgreSQL + Redis + API)

```bash
cp .env.example .env          # then edit: SECRET_KEY, SERVICE_API_KEY, seed passwords, CERT_HOST_PATH
docker compose up --build -d postgres redis backend
docker compose exec backend python scripts/seed_iam_from_cert.py --cert-root /data/cert
```

`CERT_HOST_PATH` is the CERT release folder on your machine (contains `LDAP/` and `logon.csv`); compose mounts
it read-only at `/data/cert`. The backend container runs `alembic upgrade head` on start.

### Without Docker (SQLite + in-process Redis; development only)

```bash
python -m venv .venv-iam && .venv-iam/Scripts/pip install -r backend/requirements.txt
export DATABASE_URL=sqlite+aiosqlite:///./iam_dev.db IAM_FAKE_REDIS=true
python -c "from alembic.config import Config; from alembic import command; c=Config('backend/alembic.ini'); c.set_main_option('script_location','backend/alembic'); command.upgrade(c,'head')"
python scripts/seed_iam_from_cert.py --cert-root D:/path/to/r4.2
python -m uvicorn backend.app.main:app --port 8000
```

### Troubleshooting

* **`pip` fails in the image build with `CERTIFICATE_VERIFY_FAILED`**: an antivirus web shield / corporate proxy re-signs HTTPS.
  Put its root certificate (PEM `.crt`) in `backend/certs/` (see the README there) and rebuild. TLS verification stays on.
* **Backend exits with `relation "roles" already exists`**: your database was created before Alembic tracked it. If the tables match
  migration 0001, record that and upgrade: `docker compose run --rm --no-deps backend alembic -c backend/alembic.ini stamp 0001_initial_auth_schema`.
* **On Windows Git Bash** prefix `docker compose exec` commands that contain `/data/cert` with `MSYS_NO_PATHCONV=1`.
* **Start the demo from a clean state**: `docker compose exec backend python scripts/reset_iam_demo.py --yes` (keeps identities and SOC operators).

`IAM_FAKE_REDIS` loses state on restart and is refused when `ENV=production`.

### Seeding from CERT

`seed_iam_from_cert.py` reads `LDAP/*.csv` (identity, job role, functional unit, department, team, supervisor,
and leaving date = last month a user appears) and `logon.csv` (working hours = 5th-95th percentile of logon/logoff
hours, working days, known PCs). Malicious windows from the CERT answers file
(`datasets/iam/answers/insiders.csv`) are excluded so "normal" is not learned from the attacks.
Resulting r4.2 seed: 1000 users (155 leave during the dataset), 1003 PCs, 66 privileged accounts, and the whole of
`logon.csv` (854,859 logon/logoff events) in `login_history` with a per-employee device list. See [IAM_DATABASE.md](IAM_DATABASE.md).

* Employees who leave stay **active** by default so their history can be replayed; `--apply-terminations`
  locks them.
* CERT has **no IP/country data**. Each functional unit gets a simulated home office (`infrastructure/iam/geo.py`);
  new-country / impossible-travel signals are therefore synthetic and are labelled as such. The replay injects them.

### Demo identities

**Phase A hardening (2026-11-20).** The local `.env` now has `SOC_DEMO_AUTOLOGIN=false` and `IAM_DEMO_ENDPOINTS=false`,
a random `SERVICE_API_KEY` and `SECRET_KEY`, and rotated SOC and employee passwords (`SOC_SEED_PASSWORD`,
`ORG_SEED_PASSWORD`; read them from `.env`, they are not printed anywhere). PostgreSQL and Redis are published on
`127.0.0.1` only. Failed sign-ins and MFA codes are limited: after `AUTH_MAX_FAILURES` (5) failures for one account within
`AUTH_FAILURE_WINDOW_SECONDS` (900 s) further attempts get HTTP 429 until the window ends (employee, SOC and legacy
analyst sign-in, MFA verify and step-up; trusted service-key logins are not counted). Legacy self-registration is off
(`ALLOW_SELF_REGISTRATION=false`) and the legacy threat/alert/analytics API needs the `analyst` or `admin` role; manage
those accounts with `python scripts/manage_accounts.py --local legacy-list|legacy-create|legacy-set-role|...`.
For a scripted test run (`eval/soc_e2e.py`, `eval/soc_latency.py`, the replay's MFA answers) switch the two demo flags
back on temporarily and recreate the backend. To answer MFA challenges by hand, enrol an authenticator app with
`python scripts/manage_accounts.py employee-totp-uri USER_ID`.

* **No password needed for demos:** only when `SOC_DEMO_AUTOLOGIN=true` (now off in `.env`) the SOC console signs in as the SOC lead by itself; after **Sign out** it shows
  *Continue as Analyst / Lead / Admin* buttons. `?role=analyst` in the console URL picks the starting role. The flag is off by default and
  the API refuses to start with it on when `ENV=production`. Set it to `false` to bring back the username/password form.

* SOC: `analyst1`, `analyst.jonna` (soc_analyst), `lead1` (soc_lead), `admin1` (admin). Password: `SOC_SEED_PASSWORD`.
* Employees: any CERT user id (e.g. `BSS0369`). Password: `ORG_SEED_PASSWORD`. TOTP secrets are derived from
  `SECRET_KEY`; `GET /api/v1/iam/dev/totp/{user}` (service key, `IAM_DEMO_ENDPOINTS=true`) returns the current code.
* Simulated apps / the model pipeline authenticate with the header `X-Service-Key: $SERVICE_API_KEY`.

## API

All under `/api/v1` unless noted. SOC routes need a bearer token from `POST /soc/auth/login`.

| Purpose | Endpoint | Who |
|---|---|---|
| Ingest model output | `POST /soc/ingest/alert` | service key or lead+ |
| Alerts / stats / action log | `GET /soc/alerts`, `/soc/stats`, `/soc/actions/log`, `/soc/actions/pending`, `/soc/activity` | analyst+ |
| Terminate session | `POST /soc/actions/terminate-session` `{alert_id?, user_id?}` | analyst+ |
| Suspend account | `POST /soc/actions/suspend-account` | lead executes; analyst *requests* |
| Force MFA re-verify | `POST /soc/actions/force-mfa` | analyst+ |
| Block device | `POST /soc/actions/block-device` `{..., device_id?}` | analyst+ |
| Mark false positive | `POST /soc/actions/mark-false-positive` `{alert_id, note}` | analyst+ (critical: lead) |
| Undo / confirm / reject | `POST /soc/actions/{id}/undo`, `/approve`, `/reject` | role of the action |
| Held logins | `GET /soc/logins/pending`, `POST /soc/logins/{id}/approve` or `/deny` | analyst+ |
| Live feed | `WS /soc/ws?token=<jwt>` | analyst+ |
| Identity directory (employees, login record, devices, connections) | `GET /soc/iam/summary`, `/soc/iam/employees`, `/soc/iam/employees/{id}`, `/soc/iam/employees/{id}/logins`, `/soc/iam/devices/{id}` | analyst+ |
| Audit | `GET /soc/audit`, `GET /soc/audit/verify` | lead+ |
| Policy | `GET /soc/policy`, `PUT /soc/policy` | read: analyst+, write: admin |
| FP feedback export | `GET /soc/feedback` | lead+ |
| Employee login | `POST /iam/auth/login`, `/mfa/verify`, `/mfa/step-up`, `/login/claim`, `/refresh`, `/logout` | employees |
| Authorisation check | `POST /iam/authz/check` `{user, action, resource, context}` | service key |
| JIT elevation | `POST /iam/authz/elevate` | lead+ |
| Dashboard-contract aliases | `GET /api/alerts`, `/api/activity`, `POST /api/alerts/{id}/action`, `/api/activity/{id}/decision` (not under `/v1`) | analyst+ |

`authz/check` returns `{allow, decision: allow|deny|step_up|hold, reason, rule, risk}`; `hold` adds an
`approval_id` to resubmit in `context.approval_id` after an analyst approves (single use).

Interactive docs: `/docs`.

## Policy

`response_policy.yaml` (hot-reloadable by `PUT /soc/policy`; invalid files are rejected and the old policy stays):

| Rolling risk | Response |
|---|---|
| < 40 | log only |
| 40-69 | monitor: step-up MFA on the next sensitive action |
| 70-84 | restrict sensitive resource groups, block removable media and cloud upload, notify analyst |
| 85-94 | terminate sessions + force MFA re-verify (automatic) |
| >= 95 or severity critical | suspend account, **staged for a soc_lead with a countdown, never automatic** |

Tiers are cumulative by default (`cumulative: true`): a user at 90 also keeps the restrictions of the lower tiers.
Per-threat playbooks (bulk download, cloud upload, privilege escalation, after-hours DB, repeated failed share
access with lock after N more, disabled endpoint agent) are layered on top.

`playbook_min_risk` (optional, default `0`) applies playbooks only when the user's rolling risk is at least that value.
With `0` every alert gets its playbook, which the employee-portal demo relies on (its alerts carry risk 45-68). An
offline replay of the CERT test period (`eval/policy_replay.py`) showed that with the current detectors most blocking
actions came from playbooks fired by medium-risk alerts (147 of 189 blocked accounts); setting `playbook_min_risk: 70`
reduced blocked accounts to 42. Choose the value with the replay before enabling automatic enforcement.

Safeguards: automatic disruptive actions are capped (default 10/min, extras are staged for an analyst);
privileged job roles (President, VP, Director, Chief Engineer, ITAdmin) need two distinct human approvers for any
blocking action; analysts cannot act on, approve for, or undo actions on their own account; every action stores
its previous state and has an undo.

Rolling risk: `new = max(old, alert) + 0.25 * min(old, alert)` capped at 100, halving every 24 h
(event time, so replays decay consistently).

Login risk (`authz_policy.yaml`): new country 35, impossible travel 60 (>900 km/h over >150 km), new device 20,
off-hours 15, plus half the user's risk. `<30` allow, `30-59` step-up MFA, `60-109` hold for analyst
(auto-deny after 10 min), `>=110` deny. A suspended/terminated account, a held or blocked device or risk >= 95 override the sum.

## From the existing models to alerts

The trained models score **sessions**; they do not emit `threat_type`, severity or a 0-100 score.
`infrastructure/iam/alert_adapter.py` derives them (documented at the top of the file):

* `risk_score` = fusion score calibrated to the fusion bands (LOW < 0.25 -> 0-39, MEDIUM < 0.5 -> 40-69, HIGH -> 70-100);
* `severity` = fusion category, HIGH with all three base models agreeing becomes critical;
* `threat_type` = chosen from session behaviour (USB + many files = bulk download, several PCs + GNN flag = privilege
  escalation, mostly after-hours = after-hours access, ...). This labels the *kind* of anomaly; it does not change the score.

A Redis-stream consumer (`ALERT_STREAM_ENABLED=true`, `XADD alerts.in * payload '<json>'`) accepts the same JSON.

## Audit log

`audit_log` rows hold `prev_hash` and `hash = SHA-256(prev_hash || canonical JSON(entry))`. Editing, deleting, re-ordering
or re-hashing any past row breaks verification (`GET /soc/audit/verify` returns the first bad `seq`). On PostgreSQL a trigger
also rejects UPDATE/DELETE/TRUNCATE. Every login decision, authz decision, policy trigger, analyst action, undo and
policy change is recorded with who, what, when, why (alert id + rule) and automatic-vs-manual.

## Tests

```bash
python -m pytest backend/tests -q        # 157 tests; IAM tests need no Docker (SQLite + fakeredis)
```

Covered: policy tier mapping and playbooks, impossible travel and login matrix, session revocation / refresh rotation,
undo of every reversible action, two-person rule, self-action block, rate limiting, hash-chain tampering (edit, delete,
re-hash, swap), RBAC/ABAC/JIT, held-login approval and 10-minute auto-deny, false-positive feedback, policy admin,
risk decay, alert adapter, CERT seeding, event bus, production guards.

## Known limitations

* Verified end to end in Docker (PostgreSQL 16, Redis 7, backend image built from `backend/Dockerfile`): migration,
  CERT seeding inside the container, full replay, live console at `http://localhost:8000/soc`, audit chain, the append-only
  trigger, tamper detection, action + undo. The frontend container was not touched (it reported "unhealthy" before and after).
* The Keycloak / Azure AD / EDR / proxy adapters are stubs that raise `NotImplementedError` (by design, so enforcement
  can never be silently skipped).
* Redis state changes are applied before the DB commit; a crash in between can leave a session revoked without its audit row.
* After a replay the rolling risk keeps decaying in wall-clock time (half-life 24 h), so scores shown a day later are lower.
* The React app in `frontend/` was not changed; the SOC console is `dashboard/soc.html`.

* The React app reaches the console through the Vite dev proxy (`/soc`, `/health`, `/api` incl. WebSocket). A production build needs the same
  proxy rules in nginx (`frontend/nginx.conf`) or the console opened directly at `http://<backend>:8000/soc`.
