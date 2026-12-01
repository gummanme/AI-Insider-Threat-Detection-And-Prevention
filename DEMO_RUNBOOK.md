# AI-ITDPS: demo runbook

## Before the presentation (about 5 min)
1. Start Docker Desktop, then run `docker compose up -d` in `insider_threat\insider_threat`. All four containers should show *healthy* in `docker ps`.
2. Start the employee portal by running `employee_portal\start_portal.bat` (it serves http://localhost:8100).
3. Sign in:
   * **React app** (http://localhost:5173): `demo@insidershield.com`.
   * **SOC console** (http://localhost:8000/soc): `lead1`. Its password is `SOC_SEED_PASSWORD` in `.env`.
   * The header should show **"Live · push (WebSocket)"**.
4. Preview the live alert without sending anything: `.\.venv-iam\Scripts\python.exe scripts\demo_live_alert.py --dry-run`

## Demo flow (detection → risk → alert → investigation → explanation → prevention)

1. **Detection at scale.** In the React app, open the **Dashboard**.
   * The models scored 470,591 CERT r4.2 sessions; 1,190 are HIGH and 35,570 MEDIUM.
   * **AI Model Analytics** shows the Isolation Forest, LSTM autoencoder, GNN (GraphSAGE) and fusion results.
   * Anomaly rates are not accuracy; label-based evaluation is in the paper.
2. **Explainability.** Click the top session on the dashboard to open its investigation:
   * the grounded explanation;
   * scores from each model;
   * SHAP features (USB and file activity push it towards "anomalous");
   * graph context (30 PCs, 25 users).
3. **Live detection to response.** Run `.\.venv-iam\Scripts\python.exe scripts\demo_live_alert.py`. This delivers a real, already-scored session as a new alert. In the SOC console, the alert arrives instantly over the WebSocket push. Click it to show:
   * risk score and rolling user risk;
   * **Model evidence**: per-model bars, SHAP impact, the grounded explanation;
   * the **incident** it was grouped into;
   * the **automated prevention** that the response policy executed: session termination, MFA step-up, blocked categories, and so on;
   * account suspension, which is never automatic: it waits in **Prevention → Awaiting confirmation**.
4. **Human control.** In the drawer, click **Undo** on one action, or **Mark false positive**, which reverts all automatic actions and lowers the risk. Open the incident: acknowledge it, add a note, then resolve it.
   * Two-person rule (for privileged accounts): `--insider` replays a CERT-labelled insider (BSS0369, a privileged account). Its actions are staged and need two leads to confirm.
5. **Identity and access.** On the **Identity & access** tab: 1,000 employees, 855k logins, devices and the employee profile. On the **User activity** tab: risk-adaptive login decisions; sign in on the employee portal to show one arriving.
6. **Integrity.** `GET /api/v1/soc/audit/verify` checks the hash-chained audit log (the known crash gap 2726 → 2759 is reported, not hidden). Detection is in **shadow mode** (`/api/v1/detection/shadow/summary`).

## Best example session (full evidence)
Session `977c2ad0-8caf-4f89-bf8a-a68f941f0830`: user **AVM0947**, PC-0285.
* **Scores:** fusion 0.690 (HIGH, the top of 470,591 sessions); **3/3 base models agree** (IF 0.88, GNN 0.89, LSTM 0.29); alert score 98.5, critical.
* **SHAP:** usb_connect 9, usb_disconnect 9 and file_access 25 drive the anomaly.
* **GraphRAG:** 30 PCs used historically, the PC is shared by 25 users, 46 events.
* **Where:** top row of the React dashboard → click it. It is also the default for `demo_live_alert.py`.
* **Caveat:** AVM0947 is **not** a CERT-labelled insider. For ground truth, use `--insider` (BSS0369).

## Fallbacks
* **Live push fails:** the console switches to polling by itself (the header shows "polling", with updates every 5 s). Nothing to do.
* **Live alert script fails:** use existing data. In the SOC console, open a **BSS0369** alert (labelled insider): model evidence bars, then **Incident #2** (19 alerts, timeline), then the employee profile (risk history 78, devices, logins). In the React app, show the investigation of the best example session above.
* **Employee portal fails:** the **User activity** tab already shows risk-adaptive login decisions (auto-allowed / MFA required) from earlier sign-ins.
* **React sign-in fails:** everything except model analytics is in the SOC console at http://localhost:8000/soc.
* **Backend stuck:** `docker compose restart backend`. It is healthy again in about 20 s, and open pages reconnect.

## Honest limitations (say them if asked)
* Prevention uses a **mock enforcement adapter**: no real directory or EDR is changed.
* SHAP values were pre-computed for a sample of 2,000 sessions, and GraphRAG evidence for the top 20. The console says so when a session has none.
* The deployed leak-free Isolation Forest runs in **shadow mode** only. No automatic actions come from it.
* SOC MFA foundations exist (encrypted TOTP, recovery codes, migration 0007), but **MFA is not yet enforced at sign-in**. The legacy React sign-in has no MFA.

## After the demo
To revert a live demo alert, open it and click **Mark false positive**: this undoes its automatic actions. Rolling risk decays with a 24-hour half-life.
