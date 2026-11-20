# D3.2: WebSocket tickets and credential-free logs

Date: 2026-11-21 (log timestamps are UTC, 2026-11-20 19:17).

**Not committed.** D3.0, D3.1 and D3.2 changes are all still in the working tree of branch `phase-a-to-c4`.

## What changed

### The live feed no longer takes a token in the URL
* **New endpoint:** `POST /api/v1/soc/ws-ticket` (any SOC operator with a valid D3.1 session).
  * It returns `{"ticket", "expires_in": 30}`.
  * The ticket is 32 random bytes (URL-safe).
  * Redis stores only its SHA-256 (`wsticket:<sha256>`), together with the username, session id and the `Origin` of the issuing request. The key expires after `SOC_WS_TICKET_SECONDS`.
* **`/api/v1/soc/ws` checks, in order:**
  1. Any `token`, `ticket` or `access_token` query parameter → refused (4401 before accept; a browser sees an HTTP 403 handshake failure).
  2. `Origin` not in `ALLOWED_ORIGINS`, `SOC_WS_EXTRA_ORIGINS` or the API's own origin → refused (4403 before accept; HTTP 403 to clients).
  3. After accept, the first message must be `{"type":"auth","ticket":...}` within `SOC_WS_AUTH_TIMEOUT_SECONDS` (5 s).
  4. The ticket is consumed atomically (`GETDEL`), so it is single use.
  5. It must not be expired, and it must be presented from the same origin it was issued to.
  6. Its session must still be valid (D3.1 checks: session exists, operator active, role unchanged).
  7. While the socket is open, the session is rechecked every `SOC_WS_RECHECK_SECONDS` (30 s). If it ends (logout, deactivation, role change), the socket closes with 4401.
* **Removed:** `operator_from_token`, the claim-only check the old socket used. `authenticate` and the socket now share `check_session`.
* **SOC console** (`dashboard/soc.html`):
  * It fetches a ticket, opens `/ws` with no query string, and sends the ticket in the first message.
  * It falls back to polling if that fails, as before.

### Credentials are kept out of new logs
`RedactSecretsFilter` is on the single handler used by the root, `uvicorn`, `uvicorn.error` and `uvicorn.access` loggers. It masks:
* `token=`, `ticket=`, `access_token=`, `refresh_token=`, `claim_token=`, `password=` and `code=` values;
* `Bearer …` values;
* any JWT-shaped string.

It works on both plain uvicorn messages and structlog event dictionaries.

### Historical logs
* Preserved and not rewritten. The live container log is untouched.
* An unmodified copy was exported as evidence to `db_backups/logs_evidence_2026-11-21/`:
  * 3,390 lines, including 4 historical `ws?token=` lines;
  * `SHA256SUMS.txt`, container info, and a README marking it confidential.
* Its 2 tokens expired on 2026-11-20 (D3.0 assessment), so no revocation is needed.
* **Access restriction:**
  * The copy sits outside the repository and is excluded from packaging.
  * Anyone with Docker access can still read the live container log; no OS permission changes were made.
  * Recommendation: limit Docker group membership, and rotate the container log, or cap it with log-opts, when the stack is next recreated.

### Settings added (`config.py`)
`SOC_WS_TICKET_SECONDS=30`, `SOC_WS_AUTH_TIMEOUT_SECONDS=5`, `SOC_WS_RECHECK_SECONDS=30`, `SOC_WS_EXTRA_ORIGINS=""`

### Files
* **Source:** `infrastructure/redis/stores.py` (`WsTicketStore`), `infrastructure/iam/container.py`, `application/iam/soc_auth.py`, `presentation/api/v1/iam/soc.py`, `infrastructure/logging/logger.py`, `config.py`, `dashboard/soc.html`.
* **Tests:**
  * New: `backend/tests/iam/test_d3_2_ws_tickets.py` (12 tests).
  * Updated: `test_d3_auth_baseline.py`:
    * the route inventory has 72 entries (+`POST /soc/ws-ticket`);
    * the WebSocket access is now classified as `ws-ticket`;
    * the "token in URL opens the feed" baseline now expects 4401;
    * the D3.2 target's xfail marker is removed, and the test now passes.

## Verification

| Check | Result |
|---|---|
| D3.2 tests | 12 passed |
| D3 baseline | 17 passed, 1 xfailed (D3.3 MFA target only) |
| Backend (all) | **283 passed, 1 xfailed** |
| Employee portal | **28 passed**; no portal file modified since the pre-D3 backup |
| Frontend `tsc --noEmit` | clean |

### Live (running backend)
| Case | Outcome |
|---|---|
| Ticket without a session | 401 |
| Valid ticket, same origin | `hello` (lead1) |
| Same ticket again (replay) | closed 4401 |
| Ticket after 32 s (expiry) | closed 4401 |
| Old `?token=<access token>` | refused (HTTP 403 handshake) |
| `?ticket=` in URL | refused (HTTP 403 handshake) |
| Origin `http://evil.example` / no Origin | refused (HTTP 403 handshake) |
| Ticket issued to `localhost:5173`, used from `localhost:8000` | closed 4401 |
| Ticket issued and used from `localhost:5173` | `hello` |
| Garbage ticket | closed 4401 |
| Ticket issued, then session logged out | closed 4401; new ticket 401 |

### New log lines
* 61 lines after the live run started, 41 of them mention the socket.
* **0 credential-shaped strings.**
* The two deliberate URL attempts were logged as `ws?token=[REDACTED]` and `ws?ticket=[REDACTED]`.

### Browser check of the real SOC console (2026-11-20 19:26 UTC)
**Setup:**
* Built-in browser pane at `http://localhost:8000/soc`.
* The owner signed in as `lead1` through the console's own form; no password or token was handled by the assistant.
* The page's state was read without reading tokens: transport, socket state and URL, and request URLs with their status codes.

| Check | Result |
|---|---|
| Sign-in | `POST /soc/auth/login` 200, then the data loads |
| Ticket obtained | `POST /soc/ws-ticket` 200 |
| Connection | socket open (`readyState` 1) at `ws://localhost:8000/api/v1/soc/ws`, **no query string**; header shows "Live · push (WebSocket)"; backend logged `"WebSocket /api/v1/soc/ws" [accepted]` |
| Live update | One synthetic `alert.new` event was published to the Redis `soc.events` channel. **No database record was created.** It reached the console's single subscriber. The console showed the toast "New low alert: D3.2 browser push check…" and reloaded its data. No polling ran while push was active. |
| Polling fallback | New WebSocket connections were blocked in the page and the open socket was closed. The console fetched a ticket to reconnect, could not connect, and switched to "Live · polling". It reloaded the data every 5 s (two cycles observed). The unused ticket expires in 30 s. WebSocket was then restored and push resumed. |
| Sign out | Socket closed (close event 1005, `readyState` 3); no reconnect attempt and no new ticket; stored tokens cleared; header shows "Sign in to connect" |

**Finding:** the console's **Sign out** is client-side only.
* `signOut()` in `dashboard/soc.html` clears the tokens and closes the socket, but never calls `POST /soc/auth/logout`. No logout request was sent, and no `soc.logout` audit entry was written (the last entry is `soc.login` at 19:26:30).
* So the server-side session from this sign-in stays valid until its tokens expire. The browser no longer holds the tokens.
* Server-side logout itself works, as verified in D3.1 and above: it revokes the session, and the socket recheck closes any open feed with 4401. Only the console's button does not call it.
* This dates from before D3.2. The D3.1 endpoint was never wired into the console. **Fixed below.**

### Fix: console sign-out ends the server session
Only the sign-out flow in `dashboard/soc.html` changed. Nothing else in the UI changed, and employee portal authentication is untouched.

**New `serverLogout()`:**
* Calls `POST /api/v1/soc/auth/logout` with the current access token.
* If that returns 401 and a refresh token exists, it refreshes once and retries. This covers an access token that expired while the session was still alive.
* If both tokens are refused, the session has already ended, which counts as success.
* Returns a short reason on any other failure. No token is logged or displayed.

**`signOut(msg, manual)`:**
1. Sets the console offline and closes the socket first. This removes its `onclose`, and the reconnect timer checks the offline flag, so the socket cannot reopen.
2. Calls `serverLogout()` when the operator clicked **Sign out** and holds a token. The automatic sign-out after a 401 does not call it, because the server has already refused the session.
3. Always clears the tokens from memory and `sessionStorage`.
4. Shows "Signed out in this browser, but the server did not confirm the sign-out (reason). The session will stop working when it expires." when the server did not confirm.
5. Ignores repeat clicks while sign-out is running.

**`openWs()`:** if the operator signs out while a ticket request is in flight, the console no longer connects with it.

**Browser verification** (owner signed in as `lead1` through the form; tokens were checked only by status code, inside the page):

| Check | Result |
|---|---|
| Sign-in, ticket, push | login 200, ws-ticket 200, socket open with no query string, header "push (WebSocket)"; a synthetic `alert.new` (no database record) showed the toast |
| Reconnection | socket dropped, then reconnected by itself with a fresh ticket (`readyState` 1, push) |
| Polling fallback | new sockets blocked: "Live · polling" with 5 s reloads; then restored to push |
| Sign out | `POST /soc/auth/logout` **200**; socket closed (1005), no reconnect and no new ticket; memory and storage cleared |
| Old access token after sign-out | `/auth/me` 401, `/alerts` 401, `/ws-ticket` 401 |
| Old refresh token after sign-out | `/auth/refresh` **401** |
| Audit | seq 2774 `soc.logout` lead1 (session `6b8fb7da`) |
| Server session count for lead1 | 2 → 1. The one left is the orphan from the first browser check, made before this fix; its tokens are no longer held anywhere and it expires on its own. |
| Logout fails (request blocked in the page) | Local state was still cleared and the sign-in screen showed the warning with "backend not reachable"; the button was re-enabled. As expected, the server session was still valid (200). It was then ended properly: logout 200, then 401, audit seq 2776 `soc.logout`. |

**Regression after the fix:**
* Backend: **283 passed, 1 xfailed** (D3.3 MFA target).
* Employee portal: **28 passed**; no portal file changed.
* Frontend `tsc`: clean.
* Console script: parses.

**Logs and audit after the fix:**
* New log lines since 19:25 UTC: 348, with **0** credential-shaped strings.
* Audit chain (read-only): ok over 1,507 entries (seq 1238–2776); the only gap is the known 2726 → 2759 crash gap.
* New entries since the D3.2 fingerprint: 2772–2776, all `soc.login` / `soc.logout` for lead1 from these checks.

## Database and audit integrity
* Compared with `fingerprint_after_d3_1`, only `audit_log` changed: **+4** (`soc.login`/`soc.logout` ×2 for lead1, from the live checks). All other tables and the Redis risk scores are identical.
* `access_events`, `login_history` and employee data are unchanged since D3.1.
* **Audit chain** (read-only): ok over 1,502 entries (seq 1238–2771); the only gap is the known crash gap 2726 → 2759.
* Stored as `db_backups/2026-11-21_pre_d3/fingerprint_after_d3_2.txt`.

## Housekeeping: leftover session revoked (2026-11-20 19:38 UTC)
* **Identified:** the only open SOC session for any operator was `lead1` session `c279b693`.
  * It was created 19:26:30 (audit seq 2772 `soc.login`) by the first browser check.
  * Its sign-out never reached the server, because that was before the console fix.
* **Revoked:** only that session, through the application's session store and audit service. Its Redis session record and index entry were removed. No other sessions existed and none were touched; no records were deleted.
* **Audit:** seq 2777 `soc.session_revoked`, actor `maintenance` (system), subject `lead1`, session `c279b693`, reason "D3.2 housekeeping: session left open by the pre-fix console sign-out (first browser check)".
* **Token check:**
  * The browser's original tokens were wiped by the old sign-out, so they could not be replayed.
  * Equivalent tokens were rebuilt in memory inside the backend container: same signing key and session id, and the refresh token carried the session's current refresh id, the only one the server would accept. They were never printed.
  * Before revocation the access token was accepted (`/auth/me` 200).
  * After revocation: `/auth/me` 401, `/alerts` 401, `/ws-ticket` 401, `/auth/refresh` 401.
* **Audit chain** (read-only): ok over 1,508 entries (seq 1238–2777); the only gap is the known 2726 → 2759 crash gap. Open SOC sessions afterwards: 0.
