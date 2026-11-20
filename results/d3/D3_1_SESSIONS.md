# D3.1: server-side SOC sessions (2026-11-21)

**Pre-check:** the D3.0 backup `db_backups/2026-11-21_pre_d3/` is present and both files pass `sha256sum -c`.

## Files changed
| File | Change |
|---|---|
| `backend/app/infrastructure/redis/stores.py` | New `SocSessionStore`: `socsess:<sid>` (username, role at sign-in, current refresh jti; TTL = refresh lifetime) and `socsess_user:<username>`; atomic refresh rotation (WATCH/MULTI) |
| `backend/app/infrastructure/iam/container.py` | `soc_sessions` store |
| `backend/app/application/iam/soc_auth.py` | Tokens carry `sid`; `authenticate()` per request; rotating `refresh()` with reuse detection; `logout()`; the claim-only `operator_from_token` is kept **only** for the WebSocket (D3.2) |
| `backend/app/presentation/api/v1/iam/deps.py` | `operator_with` / `service_or_operator` use `authenticate()` (session + current operator record) |
| `backend/app/presentation/api/v1/iam/soc.py` | `POST /soc/auth/logout`; refresh now runs in a write unit (rotation + audit) |
| `backend/tests/iam/test_d3_1_soc_sessions.py` | 14 new tests |
| `backend/tests/iam/test_d3_auth_baseline.py` | Route inventory 70 → 71 (logout); three D3.1 targets un-marked; the role-change target now expects **401** (session invalidated), per the owner's D3.1 requirement |

**Migrations:** none. Sessions live in Redis; no table and no existing record was altered.

## Behaviour

* **Sign-in** creates a server-side session (7 days). The access token (30 min) and refresh token both carry its `sid`.
  The audit entry `soc.login` records the first 8 characters of the sid.
* **Every HTTP request** requires:
  * the session to exist;
  * the operator to exist and be active;
  * the operator's current role to equal the role at sign-in.

  Role and employee identity (for the self-action rule) are read from the database, so a forged role claim has no
  effect.
* **Deactivation or any role change** (up or down) revokes the session on the next request, audited as
  `soc.session_revoked`. Reactivating the operator does not revive old sessions.
* **Refresh** returns a new access and refresh pair and invalidates the presented refresh token (audited
  `soc.refresh`). Presenting an already-used refresh token, or losing a concurrent rotation race, revokes the whole
  session, including the newly rotated pair (audited `soc.refresh_reuse`).
* **Logout** (`POST /soc/auth/logout`) revokes the session immediately (audited `soc.logout`). It is idempotent, and
  other sessions of the same operator are unaffected.
* **Tokens issued before D3.1** (no `sid`) are refused: operators sign in again once.
* **Unchanged in D3.1:** MFA, the WebSocket (claim-only check until D3.2), React authentication, the iframe, legacy
  authentication, and employee authentication.

## Tests
| Suite | Result |
|---|---|
| Backend (all) | **270 passed, 2 xfailed** (the remaining D3.2 and D3.3 targets) |
| D3 baseline | 16 passed, 2 xfailed |
| D3.1 tests | 14 passed |
| Employee portal | **28 passed**; no portal source file changed since the D3.0 backup |

## Live verification
**SOC sessions:**
* Sign-in issues tokens with a `sid`; `/soc/auth/me` returns 200.
* Refresh rotates (200) and the new pair works.
* Re-using the old refresh token → 401, "already used; session revoked", and the rotated pair is then refused too.
* After logout, both the access and the refresh token are refused (401).

**Employee portal path:** employee sign-in, `/iam/auth/me` and logout behave as before (200, 200, 200).

## Database and audit integrity
* Compared with `fingerprint_pre_d3`: 15 of 18 items are identical (including the Redis risk scores).
* **`audit_log` +6**: `soc.login` ×2, `soc.refresh`, `soc.refresh_reuse`, `soc.logout`, `auth.login`.
* **`access_events` +1, `login_history` +2**: the employee sign-in and sign-out used in the live check. The first 228
  access events still match the pre-D3 fingerprint.
* **Audit chain** (verified read-only): ok, 1,498 entries; the only gap reported is the known crash gap 2726 → 2759.
