# Demo database clean-up plan (dry run, 20 November 2026)

**Status: nothing has been deleted.** This plan waits for your approval.

* The record-by-record list is in `cleanup_dry_run.json`, in this folder. It is produced by
  `scripts/cleanup_test_data.py --local`, which runs in a read-only transaction.
* **This is not the project reset.** `scripts/reset_iam_demo.py` would delete *every* alert, the whole audit log,
  all sign-in and authorization history, and reset every account. It is **not** used.

## 1. Backup (taken and verified before any change)

| Item | Location | Size | SHA-256 |
|---|---|---|---|
| PostgreSQL (`pg_dump -Fc`, whole database) | `E:\Users\Rachana J\Downloads\insider_threat (2)\db_backups\2026-11-20_pre_cleanup\insider_threat_pre_cleanup.dump` | 11,777,718 B | `ea3bcceb…6e6e` |
| Redis snapshot (risk scores, sessions, counters) | `…\db_backups\2026-11-20_pre_cleanup\redis_pre_cleanup.rdb` | 9,679 B | `437ed2e3…e036` |
| Checksums | `…\db_backups\2026-11-20_pre_cleanup\SHA256SUMS.txt` | | |

**How the backups were verified:**
* The PostgreSQL dump was restored into a temporary database (`backup_verify_tmp`). Its row counts matched the live
  database in all 19 tables, and an MD5 over the audit log's hash chain matched (`488c46c7…9cd3`). The temporary
  database was then dropped.
* The Redis snapshot passed `redis-check-rdb` ("RDB looks OK", 140 keys).

**Where the backups live:** the folder is outside the project, so it is never packaged into the evidence ZIP. It
contains password hashes, so treat it as sensitive.

**Restore** (only if needed):
`docker cp <dump> insider_postgres:/tmp/r.dump` then
`docker exec insider_postgres pg_restore -U $POSTGRES_USER -d $POSTGRES_DB --clean --if-exists /tmp/r.dump`.

## 2. What would be deleted (test-generated only)

### Alerts: 56 (ids 126–181)

| Alert ids | Source | Employees | Created (UTC) | Status |
|---|---|---|---|---|
| 126–177 (52) | `eval/soc_latency.py` (50 measured runs + smoke test), model `soc_latency` | 52 employees, one alert each (list below) | 2026-11-17 16:46–17:29 | open (all actions undone) |
| 178 `e2e-BWP0202-1795144997` | `eval/soc_e2e.py` re-run in the first audit, model `soc_e2e` | BWP0202 | 2026-11-20 03:23:17 | open |
| 179 `e2e-crit-BWP0202-1795144997` | same run (critical alert, staged suspension) | BWP0202 | 2026-11-20 03:23:17 | open |
| 180 `audit-probe-CLB0774-1795145060` | first audit's live probe, model `audit_probe` | CLB0774 | 2026-11-20 03:24:20 | open |
| 181 `portal-3c72660419872aae` | **the IEB0153 test alert** from the supplementary audit's browser test (5 downloads), model "Employee workspace DLP rules" | IEB0153 | 2026-11-20 10:59:49 | open |

The latency-test employees:
* AAE0190, AAF0535, AAF0791, AAL0706, AAM0658, AAN0823, AAS0442, AAV0450, AAW0353
* ABC0253, ABH0663, ABM0845, ABN0239, ACV0812, ADC0391, ADD0846, ADF0397, AES0827
* AGB0186, AGB0643, AHC0142, AHD0848, AHG0634, AHM0410, AIB0948, AIH0675, AIM0627
* AIP0394, AIP0982, AIS0405, AJC0840, AJD0074, AJH0175, AJL0462, AJN0607, AJP0723
* AJR0319, AJR0932, AKC0924, AKF0709, AKH0758, AKK0329, AKR0057, AKW0167, ALB0892
* ALC0788, ALD0529, ALD0544, ALH0402, AMH0464, AMH0794, AMR0318

Four of them are portal demo employees: AAE0190, AAL0706, ABN0239 and AIM0627.

### Records linked to those alerts

| Table | Rows | Ids | Notes |
|---|---|---|---|
| `enforcement_actions` | 384 | 101–484 | **All 384 are already `undone`.** By type: 111 block_category, 55 monitor, 55 terminate_sessions, 54 restrict_resources, 54 notify_analyst, 53 force_mfa, 1 suspend_account, 1 revoke_elevated. Created 2026-11-17 16:46 to 2026-11-20 10:59 |
| `action_approvals` | 1 | 4 | `lead1` approved action 472 (the e2e suspension), 2026-11-20 03:23:17 |
| `user_restrictions` | 220 | 42–261 | **All 220 already inactive** |
| `fp_feedback` | 0 | n/a | none |

### Legacy test accounts (React app sign-in): 2

| Account | Role | State | Refresh tokens (deleted with it) |
|---|---|---|---|
| `audit.probe.1795172527@example.com` | user (was self-assigned admin; demoted in Phase A) | inactive | 1 |
| `audit.probe.ui@example.com` | user | inactive | 1 |

### Risk reset (no rows deleted)

* The 55 employees above have no other alerts. Their rolling risk is reset to 0: the Redis `risk:<id>` key is
  deleted and `org_users.risk_score` is set to 0.
* This clears the risk left behind by the tests (for example IEB0153 at 65, which currently forces MFA at her next
  sign-in).
* All 55 accounts are already `active`.

## 3. What is kept

* **The 30 demo alerts from the 29 October replay:**
  * 24 model alerts ("IF+LSTM+GNN+CNN fusion": 5 + 18 + 1);
  * 6 "replay extra (synthetic)".
  * Their 16 enforcement actions and 6 restrictions are kept too.
* **The whole audit log: 1,447 entries (seq 1238–2684), untouched.**
  * 826 of these entries mention a deleted alert id. They stay as they are; there is no foreign key, so nothing
    changes in them and the hash chain stays valid.
  * Entries before seq 1238 were already removed by an earlier full reset, before these audits.
* **Security evidence from both audits:**
  * `access_events` (228) and `authz_decisions` (319): sign-ins, failed logins, holds and decisions, including the
    probe and brute-force tests.
  * Their audit-log entries (`auth.login_failed`, `auth.throttled`, `soc.login_failed` and so on).
  * The JSON evidence files in `results/audit_2026-11-20/`.
* **Everything else:** `login_history` (855,274 CERT logons), identities, baselines, devices, SOC operators,
  `demo@insidershield.com` and `chet@gmail.com`.

## 4. How it will be applied (after approval)

```bash
python scripts/cleanup_test_data.py --local --apply --yes
```

* **One transaction.** The script deletes exactly the ids listed in the dry-run report and checks every row count
  against the plan. Any mismatch rolls the whole transaction back.
* **The clean-up is itself audited.** It appends one `admin.test_data_cleanup` entry that records the deleted ids and
  counts. Nothing in the audit log is edited or removed.
* **Afterwards:** a re-run of the dry run should report 0 test records, and the audit-chain verification should pass.

**Counts before and after:**

| Table | Before | After |
|---|---|---|
| `soc_alerts` | 86 | 30 |
| `enforcement_actions` | 400 | 16 |
| `user_restrictions` | 226 | 6 |
| `action_approvals` | 1 | 0 |
| `users` | 4 | 2 |
| `audit_log` | 1,447 | 1,448 (the new clean-up entry) |
