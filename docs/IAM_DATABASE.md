# IAM database (PostgreSQL)

The identity dataset behind the SOC console's **Identity & access** tab. Every employee has an id, a company
login record (timestamp + device id for each logon/logoff), the devices they have used, and their connections to
other employees. Authentication, authorisation, prevention and audit state sit next to it in the same database.

```mermaid
erDiagram
  org_users ||--o{ login_history : "logs on / off"
  org_users ||--o{ user_devices : "uses"
  devices   ||--o{ user_devices : "used by"
  devices   ||--o{ login_history : "logon on"
  org_users ||--o{ org_users : "supervisor_id"
  org_users ||--o{ org_user_roles : "JIT grants"
  org_users ||--o{ user_restrictions : "restricted by"
  org_users ||--o{ soc_alerts : "alerts about"
  soc_alerts ||--o{ enforcement_actions : "triggers"
  enforcement_actions ||--o{ action_approvals : "approved by"
  org_users ||--o{ access_events : "login attempts / held actions"
  org_users ||--o{ authz_decisions : "access checks"
  org_users ||--|| user_baselines : "normal pattern"
```

## Employee identity and login record

| Table | What it holds | Key columns |
|---|---|---|
| `org_users` | One row per employee (from CERT LDAP) | `user_id` (e.g. `BSS0369`), `name`, `email`, `job_role`, `functional_unit`, `department`, `team`, `supervisor_id`, `employment_status`, `termination_date`, `account_state`, `is_privileged`, `totp_secret`, **`first_login_at`, `last_login_at`, `login_count`** |
| `login_history` | Every logon and logoff | **`user_id`, `ts`, `device_id`**, `activity` (`Logon`/`Logoff`), `source` (`cert` = CERT logon.csv, `iam` = made through this service), `ip` |
| `devices` | One row per PC | `device_id` (e.g. `PC-3672`), `owner_user_id`, `trust`, `blocked`, `login_hold` |
| `user_devices` | Which employee has used which device | `user_id`, `device_id`, `first_seen`, `last_seen`, `logon_count`, `is_primary` |
| `employee_connections` (view) | Who is connected to whom | `user_id`, `other_user_id`, `kind` = `shared_device` / `supervisor` / `direct_report`, `device_id`, `my_logons`, `their_logons` |
| `user_baselines` | Learned normal pattern | `work_start_hour`, `work_end_hour`, `workdays`, `known_devices`, `home_city`, `known_countries` |

`employee_connections` is a view, so it can never disagree with `user_devices` and `org_users`.

On r4.2 the loaded dataset is 1,000 employees, 854,859 logon/logoff events (2 Jan 2010 to 17 May 2011), 1,003 devices,
24,271 employee-device links and 963 devices used by two or more employees. Timestamps are the CERT originals; logins made
through the IAM service are appended with their own timestamps (`source = 'iam'`).

## Authentication, authorisation, prevention, audit

| Area | Tables |
|---|---|
| Authentication | `access_events` (every login attempt: decision, reasons, held/approved/denied), `org_users.totp_secret`; live sessions are in Redis |
| Authorisation | `org_user_roles` (JIT grants with expiry), `user_restrictions`, `authz_decisions`; base roles and permissions come from `authz_policy.yaml` |
| Prevention | `soc_alerts`, `enforcement_actions` (with `previous_state` for undo), `action_approvals`, `fp_feedback` |
| Audit | `audit_log` (SHA-256 hash chain, append-only trigger) |
| SOC staff | `soc_operators` (role `soc_analyst` / `soc_lead` / `admin`, linked to their own employee id) |

## Loading and using it

```bash
docker compose exec backend python scripts/seed_iam_from_cert.py --cert-root /data/cert     # identities + login history
docker compose exec backend python scripts/seed_iam_from_cert.py --cert-root /data/cert --reload-history   # reload logon.csv
```

Example queries:

```sql
-- one employee's company logins: id, timestamp, device
SELECT user_id, ts, device_id, activity FROM login_history WHERE user_id = 'BSS0369' ORDER BY ts DESC LIMIT 20;

-- first and last login to the company, and how often
SELECT user_id, first_login_at, last_login_at, login_count FROM org_users ORDER BY login_count DESC LIMIT 10;

-- who else has logged on to this employee's devices
SELECT other_user_id, count(DISTINCT device_id) AS shared_devices, sum(their_logons) AS logons
FROM employee_connections WHERE user_id = 'BSS0369' AND kind = 'shared_device'
GROUP BY other_user_id ORDER BY shared_devices DESC LIMIT 10;

-- everyone who used one device
SELECT u.user_id, o.name, u.logon_count, u.first_seen, u.last_seen
FROM user_devices u JOIN org_users o USING (user_id) WHERE u.device_id = 'PC-3672' ORDER BY u.logon_count DESC;

-- management chain
SELECT user_id, other_user_id AS supervisor FROM employee_connections WHERE kind = 'supervisor' AND user_id = 'BSS0369';
```

## API (SOC login required, analyst or above)

| Endpoint | Returns |
|---|---|
| `GET /api/v1/soc/iam/summary` | totals, departments, history period |
| `GET /api/v1/soc/iam/employees?q=&unit=&state=&sort=&limit=&offset=` | directory: id, role, account state, risk, first/last login, login count, device count |
| `GET /api/v1/soc/iam/employees/{id}` | profile: identity, authentication (sessions, MFA, recent decisions), authorisation (roles, permissions, restrictions, recent access checks), devices with other users, connections, login history, alerts and actions |
| `GET /api/v1/soc/iam/employees/{id}/logins?limit=&before_id=` | paged login history |
| `GET /api/v1/soc/iam/devices/{device_id}` | who logged on to a device, and when |

Migration: `backend/alembic/versions/0003_identity_login_history.py` (adds the columns, two tables and the view).
