# D3.3a: SOC operator MFA foundations

Date: 2026-11-21 (log and database timestamps are UTC, 2026-11-20 ~19:40–20:25).

**Scope:** dependencies, settings, an additive migration, encryption, stores, service foundations and unit tests.

**Not done (D3.3b/c):**
* MFA is **not enforced**: `SOC_MFA_REQUIRED=false`, and sign-in is unchanged.
* No API routes, CLI, console UI or real-operator enrollment.
* Demo sign-in is not yet disabled.

**Not committed or pushed.**

## Approved decisions applied
1. **Admin-issued one-time enrollment codes:** 120 bits, keyed hash only, single use, bound to one operator, 24 h lifetime, and reissuing revokes earlier ones.
2. **Demo/passwordless sign-in disabled when MFA is required:** enforced in D3.3b, together with `SOC_MFA_REQUIRED`.
3. **MFA reset through the CLI only:** the service method exists now; the CLI command comes in D3.3b.
   * No self-reset, and a reason is required.
   * A reset revokes **every** session of the operator, and recovery and enrollment codes.
   * The operator must enroll again.
4. **12 h absolute session lifetime:** the `SOC_SESSION_MAX_HOURS=12` setting is added; it is enforced in D3.3b.
5. **`cryptography` + `segno`:** added, and the Docker image rebuilt.

## Files

**New:**
* `backend/app/infrastructure/security/mfa_crypto.py`:
  * AES-256-GCM keyring with key id and rotation (previous keys decrypt only);
  * data bound to operator and purpose;
  * keyed code hashing, plus code generation and normalisation;
  * key validation, including independence from `SECRET_KEY`.
* `backend/app/application/iam/soc_mfa.py`: `SocMfaService`, which provides:
  * enrollment codes, and start/confirm enrollment (server-side QR via segno);
  * TOTP with step replay protection, and recovery codes (single use, regeneration);
  * challenges, the throttle `socmfa:<user>`, admin reset and status;
  * fails closed (`MfaUnavailable`, 503) on a missing or wrong key or tampered data.
* `backend/alembic/versions/0007_soc_mfa.py`: 3 new tables.
  * **Note:** `.gitignore` excludes `backend/alembic/versions/*.py` (0001–0006 were force-added), so this file needs `git add -f` at commit time.
* `backend/tests/iam/test_d3_3a_mfa_foundations.py`: 33 tests.
* `docs/SOC_MFA_KEY_MANAGEMENT.md`: key handling, backup, recovery and rotation.

**Changed:**
* `backend/requirements.txt`: `cryptography>=44.0.0,<51`, `segno>=1.6.1,<2`.
* `backend/app/config.py`:
  * new `SOC_MFA_*` settings and `SOC_SESSION_MAX_HOURS`;
  * key validation;
  * production refuses to start without `SOC_MFA_ENCRYPTION_KEY`.
* `backend/app/infrastructure/iam/db_models.py`: `SocOperatorMfa`, `SocRecoveryCode`, `SocMfaEnrollment`.
* `backend/app/infrastructure/redis/stores.py`: `SocMfaChallengeStore`. Only hashes are used as keys; it has a per-challenge lock, attempt counter and single-use consume.
* `backend/app/infrastructure/iam/container.py`, `runtime.py`: wiring (`mfa_challenges`, `soc_mfa`).
* `backend/app/infrastructure/logging/logger.py`: redaction now also covers:
  * the query values `secret=`, `recovery_code=`, `enrollment_code=` and `challenge=`;
  * `otpauth://` links;
  * structured-log fields named after credentials.
* `backend/tests/iam/conftest.py`: tests always use a throwaway MFA key, never the real one.
* `backend/tests/iam/test_adapter_seed_bus.py`: the production-settings test now also requires the MFA key.

**Outside the repository:**
* `.env`: `SOC_MFA_ENCRYPTION_KEY` appended. The file is git-ignored and was verified as such.
* `db_backups/2026-11-21_pre_d3_3/`: new backup.

## Key handling
* **Generation:** a 32-byte random key, generated straight into `.env` by a script that printed only the fingerprint, **`k1:83cd8f3b186b`**. The key was never displayed, logged or written anywhere else.
* **Checks:**
  * It is independent of `SECRET_KEY`; the settings check enforces this.
  * The running container loads the same fingerprint.
  * Tests use their own generated keys.
* **Owner action required:** make an offline backup of the key, following `docs/SOC_MFA_KEY_MANAGEMENT.md`. Without it, losing `.env` means every operator must enroll again.

## Database
* **Existing backup verified:** `2026-11-21_pre_d3` checksums OK; the dump is readable (25 table-data entries).
* **New backup** `db_backups/2026-11-21_pre_d3_3/`: `insider_threat_pre_d3_3.dump` (sha256 `7c63e773…a164`), `redis_pre_d3_3.rdb` (`4f211bfc…c441`), `SHA256SUMS.txt`, `fingerprint_pre_d3_3.txt`.
* **Migration tested on a temporary restored database** (`insider_threat_d33_test`; dropped afterwards):
  * The restored copy matched the live fingerprint (17 tables).
  * Upgrade to 0007, downgrade to 0006 and upgrade again all ran cleanly.
  * Data in every existing table was unchanged; only `alembic_version` changed.
  * The 3 new tables were empty.
  * A schema-only diff against live showed only the 3 new tables and their indexes (plus pg_dump's random `\restrict` token).
* **Live migration:** applied by recreating the backend container. Its startup runs `alembic upgrade head`, which ran `0006 → 0007`. The backend is healthy and IAM started.
* **Integrity after the migration:**
  * Compared with `fingerprint_pre_d3_3`, the only difference is `alembic_version` (0006 → 0007).
  * All 17 existing tables are identical, including `audit_log` (1,508), `soc_operators` (4) and `access_events` (229), as are the Redis risk scores.
  * The new tables are empty, and Redis has the same 134 keys.
  * The audit chain verifies (read-only) over 1,508 entries, seq 1238–2777; the only gap is the known 2726 → 2759 crash gap.
  * No historical record was modified. No operator was enrolled.
  * Stored as `fingerprint_after_d3_3a.txt`.

## Tests

| Suite | Result |
|---|---|
| D3.3a unit tests | **33 passed** |
| PostgreSQL race checks (temporary database, separate connections, no application lock) | one challenge used 8× → **1 ok / 7 refused**; one TOTP code across 8 challenges → **1 / 7**; one recovery code across 8 challenges → **1 / 7** (1 row marked used); 4 confirmations sharing one enrollment code → **1 / 3**; audit chain ok |
| Backend (all) | **315 passed, 1 failed, 1 xfailed**. The failure is `test_auth_throttle.py::test_mfa_codes_cannot_be_guessed_repeatedly` (employee MFA): it depends on the time of day and fails identically on the committed D3.2 code at 20:17 UTC ("off hours" pushes the login to *hold*). Not caused by D3.3a; not changed. |
| Employee portal | **28 passed** |
| Frontend `tsc` | clean |

**What the D3.3a tests cover:**
* **Encryption:** round trip with fresh nonces; **wrong key** (same id, and unknown id); **tampered ciphertext** (nonce, ciphertext, tag, truncated); data bound to operator and purpose; key rotation; key validation and independence from `SECRET_KEY`; production requires the key.
* **Codes and TOTP:** code entropy (120/80 bits), keyed and operator-bound hashes; TOTP ±1 step window and format.
* **Enrollment:** enrollment codes hashed, single use, bound to an operator, expiring, revoked on reissue; inactive operators refused; the secret stored only encrypted; recovery codes shown once and stored only as hashes; the pending secret destroyed; wrong confirmation codes destroy the pending enrollment.
* **Replay and races:** **TOTP replay**, including an older step after a newer one; **concurrent verification of one challenge**; **concurrent challenges with one code**; **concurrent recovery-code use**.
* **Recovery codes:** regeneration needs a fresh TOTP code and revokes the old batch.
* **Limits:** challenge rules (both factors at once refused; deactivation between steps); the MFA throttle spans challenges and is separate from the employee `mfa:` keys; operators who aren't enrolled get "enrollment required".
* **Failing closed:** a missing key means MFA unavailable, never a password fallback; a tampered stored secret or a wrong configured key both fail closed.
* **Admin reset:** revokes all sessions (2 → 0), clears the secret, revokes recovery codes and the pending enrollment code, and requires fresh enrollment; no self-reset; reason required.
* **Audit and logs:** the audit trail contains no secret, code or setup link and the chain verifies; log redaction covers MFA material.
* **Scope:** sign-in is unchanged in D3.3a; the ORM tables match the migration.

## Coverage statement
* **What D3.3 covers:** SOC operator sign-in (`/api/v1/soc/*`) only.
* **What it does not cover:**
  * **Legacy analyst accounts** (`/api/v1/auth`, the React app's email sign-in, 4 `users` rows) can still read threat, alert and analytics data **without MFA** until legacy authentication is retired in a later D3 step.
  * The **service API key** (`X-Service-Key`, machine ingestion) is not covered by MFA.
  * The **employee portal** keeps its own authentication (password + risk-based TOTP) and is unchanged.
* **This is not platform-wide MFA.**

## Not done / next (D3.3b, awaiting review)
* Wire `begin_verification`/`verify` into `/soc/auth/login` and set `SOC_MFA_REQUIRED=true`. Then:
  * sessions require `mfa=1`;
  * the 12 h absolute lifetime is enforced;
  * demo sign-in is refused with no password-only path;
  * the production check requires `SOC_MFA_REQUIRED=true`.
* API routes; CLI `soc-mfa-enroll` / `soc-mfa-reset` / `soc-mfa-status`; tests and eval scripts moved to the MFA sign-in.
* D3.3c: console screens, and enrolling the 4 operators with the owner.
