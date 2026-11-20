# D3.0: backup and baseline (2026-11-21)

**Scope:** backup and baseline only. No application code, setting, service or database record was changed.

## Backup
`db_backups/2026-11-21_pre_d3/`:
* `insider_threat_pre_d3.dump` (pg_dump -Fc);
* `redis_pre_d3.rdb`;
* `SHA256SUMS.txt`;
* `fingerprint_pre_d3.txt`.

**Verification:**
* The dump was restored into a temporary database; all 17 fingerprinted tables were identical to the live database,
  and the temporary database was dropped.
* The Redis snapshot passed `redis-check-rdb` (134 keys).
* Redis risk fingerprint: `212f4810cdbe8392` (59 keys).
* After D3.0, the live fingerprint is identical to the pre-D3 fingerprint.

## Baseline tests: `backend/tests/iam/test_d3_auth_baseline.py`

**Inventory.** All 70 SOC, IAM, detection and compatibility routes, each with the role its dependencies require,
frozen:

| Required access | Routes |
|---|---|
| public | 12 (sign-in endpoints and employee IAM routes that check their own bearer token) |
| analyst | 46 |
| lead | 4 |
| admin | 1 |
| service key or SOC lead | 4 |
| service key | 2 |
| WebSocket (query token) | 1 |

Any route or role change in D3 must update this table deliberately.

**Preserved behaviour (12 passing tests):**
* the analyst/lead/admin matrix on the read routes;
* privileged writes: policy needs admin, ingest needs service key or lead, elevate needs lead, authz needs the
  service key;
* token separation: legacy, SOC access, SOC refresh and employee tokens are each refused by the other systems;
* SOC login failures are audited and attempt-limited (5 × 401, then 429);
* a successful login returns the operator and role and is audited;
* refresh works, and an inactive operator can neither sign in nor refresh;
* demo login returns 404 when disabled;
* the self-action rule holds, and a suspension is staged and needs a lead;
* the WebSocket refuses missing and invalid tokens (4401) and accepts a valid SOC token today;
* the audit chain verifies after authentication activity.

**D3 targets (6 strict expected failures, `raises=AssertionError`), each removed by the step that implements it:**
* D3.1: deactivation ends live sessions; a role downgrade applies on the next request; server-side logout revokes
  access and refresh tokens; refresh tokens are single-use.
* D3.2: the WebSocket refuses an access token in the URL.
* D3.3: SOC login requires MFA.

## Results

| Suite | Result |
|---|---|
| Backend | **252 passed, 6 xfailed** |
| Employee portal | **28 passed** |
| React type check | 0 errors |

**Note:** older legacy-API test modules install a global mock for `get_current_active_user` and never remove it. The
cross-token test removes and restores it for its duration, so the real legacy authentication is exercised.

## Exposed tokens in logs (read-only assessment)

**What is there:**
* The backend container log (Docker `json-file`, inside the Docker VM) holds 2 distinct SOC **access** tokens in
  WebSocket URLs, logged 4 times.
* Both are for `lead1`, from the browser checks on 2026-11-20. They expired at 13:59 and 14:32 UTC.
* Their signatures still verify with the current key, but expiry is enforced, and access tokens cannot be used to
  refresh.
* No refresh tokens or other token-like strings are in the logs.

**Conclusion:** no revocation is needed. The logs are kept as evidence. Stopping new token logging and restricting
log access belong to D3.2.
