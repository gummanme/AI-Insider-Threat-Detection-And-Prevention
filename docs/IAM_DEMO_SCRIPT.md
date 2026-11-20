# 5-minute demo script (project review)

Set-up before the review (2 minutes, not part of the 5): stack running and seeded (see [IAM.md](IAM.md)),
browser tabs ready on `http://localhost:8000/soc` (signed out) and `http://localhost:8000/docs`.
Have the replay command in a terminal, not started:

```bash
python scripts/replay_cert_stream.py --cert-root <CERT r4.2 folder> --speed 7200
```

| Time | Do | Say / point at |
|---|---|---|
| 0:00 | Open `/soc`. The banner shows **sign-in**, not demo mode. Sign in as `lead1` or `analyst1` with `SOC_SEED_PASSWORD` from `.env` (password-less sign-in only if `SOC_DEMO_AUTOLOGIN=true`, now off). | "The console now needs a login. Analyst, lead and admin roles; the analyst name comes from the token, not the page." Header shows **Live · push (WebSocket)**. |
| 0:30 | Start the replay in the terminal. Alerts appear on the **Alerts** tab by themselves. | "Real CERT events in time order. Logons go through risk-adaptive login, USB and file events through the authorisation check. When a session ends, the existing fusion models' score becomes an alert. Nothing here is mocked except network location, which CERT does not have." |
| 1:00 | **Prevention** tab. Point at **Action log**: automatic actions with the `automatic` tag. KPI **Actions taken** is no longer 0 (automatic vs manual split under it). | "Risk 40-69 monitors, 70-84 restricts, 85-94 terminates sessions and forces MFA. Policy is a YAML file, not code." |
| 1:45 | **Awaiting confirmation**: the staged actions for `BSS0369` (an IT admin) with countdown and `approvals 0/2`. Click **Confirm** as `lead1` (-> 1/2), click **Sign out**, choose **Continue as Analyst** and confirm again (-> executed). | "Privileged accounts always need two different people. Suspension is never automatic: it appears here with a countdown for a lead." |
| 2:30 | Click an alert -> **Why it was flagged** (models, SHAP features, session counts). Click **Mark false positive** on a low alert. | "This stores a labelled feedback row (alert features + label) for retraining and rolls back the automatic actions from that alert." (`GET /soc/feedback`) |
| 3:00 | **User activity & login approval**. Show the held login for the impossible-travel user (reason text shows km and km/h) and the cross-department access. Click **Approve** on one, **Deny** on the other; point at the countdown ("auto-deny in 9:41"). | "New country, impossible travel, outside own department. Unresolved items are denied after 10 minutes." |
| 3:30 | **Identity & access** tab. Search `BSS0369`, open the profile: first/last login, login history (employee id, timestamp, device id), devices and who else used them, supervisor and shared-device colleagues, roles and permissions, restrictions. Click a colleague or a device to follow the connection. | "Every employee has an id, a company login record and the devices they use; authentication and authorisation state sit beside it." |
| 3:45 | Back on Prevention, click **Undo** on an executed action (e.g. *Terminate sessions*). | "Every action stores the previous state, so undo restores it exactly." |
| 4:15 | In `/docs` run `GET /soc/audit/verify` -> `ok: true`. Then tamper (PostgreSQL has an append-only trigger, so switch it off first, as a DBA/attacker would): `docker compose exec postgres psql -U <user> <db> -c "alter table audit_log disable trigger audit_log_no_update_delete" -c "update audit_log set actor='x' where seq=3" -c "alter table audit_log enable trigger audit_log_no_update_delete"`. Run verify again -> `ok: false, first_bad_seq: 3`. | "Each entry hashes the one before it, and the database refuses edits. Even someone who bypasses that is detected." |
| 4:45 | Open `GET /soc/auth/me` as `lead1` to read their linked employee id, then `POST /soc/actions/force-mfa` for that user -> 403 "cannot take action on their own account". | "Safeguards: no self-action, two-person rule, rate limit so a model misfire cannot lock everyone out, undo everywhere. Enforcement targets sit behind an adapter, so Keycloak/Azure AD/EDR drop in." |

Before the review (1 minute): `docker compose exec backend python scripts/reset_iam_demo.py --yes`, then run the replay once so the pending items are fresh (held logins are auto-denied after 10 minutes, staged actions expire after 15).

Fallbacks: if the live replay is slow, run it with `--fast` ahead of time and demo from the finished state; the
dashboard drops to **Demo mode** by itself if the backend is down, and flips back to live when it returns.
