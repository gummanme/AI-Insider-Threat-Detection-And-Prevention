# InsiderShield User Manual

## Accessing the application

From the project root, start the database, backend, and frontend with `docker compose up --build`. The backend applies the initial authentication schema migration before it starts. Open `http://localhost:5173`. For separate local processes, start PostgreSQL, apply migrations with `alembic -c backend/alembic.ini upgrade head` from the project root, run FastAPI on port 8000, and run `npm run dev` from `frontend/`. By default, the frontend sends API requests to its own origin and the Vite dev-server proxy forwards them to the backend. Set `VITE_PROXY_TARGET` to the backend URL when it is not at `http://localhost:8000`. Set `VITE_API_URL` only when the API has a URL reachable from each user's browser; do not use `localhost` for a shared/tunneled frontend.

Use an existing account to sign in. For a new account, select **Need an account? Register**, enter a valid email and a password of at least eight characters, and submit. Registration immediately signs in with the created account. The dashboard is protected; if the saved access token expires or is rejected, the application clears the session and returns to sign-in. Use **Sign out** in the top bar to end the local session.

## Navigation

- **Dashboard** gives a live summary of threat-session and alert totals and shows the highest-risk sessions returned by the threat API. Select a summary number to open its queue, or use **View all** to open the full threat list.
- **AI Model Analytics** shows pre-computed metrics from the model pipeline: Isolation Forest, LSTM Autoencoder, GNN, and the Fusion Engine. Charts and model cards use the analytics API response. Anomaly rate describes the fraction flagged by a model; it is not classification accuracy. Accuracy is unavailable because the current dataset has no ground-truth labels.
- **Threats** lists risk-scored sessions. Filter by exact user ID and risk level, then select **Apply**. Results are ordered by descending risk score and the current view reports the API page and page size.
- **Alerts** lists records from the alert API, ordered by highest risk. Choose a risk level to filter the queue. Select a row to open the investigation view for that session.
- **GraphRAG Investigation** displays the explanation and evidence available for one session: model scores, SHAP feature contributions, historical user/device relationships, and behavioral event counts. Open it from an alert row, or enter a session ID directly. Evidence that was not generated is shown as unavailable rather than fabricated.

## Understanding risk information

Risk scores are normalized between 0 and 1 and are displayed as percentages in the session tables. Risk labels are assigned by the model pipeline. Model agreement is the number of the three anomaly models that flagged the session. It is supporting evidence, not a guarantee that an event is malicious.

SHAP contributions explain which available features influenced a model score and in which direction. Graph relationship counts describe patterns present in the prepared graph evidence. Explanations and evidence are investigative aids; review the underlying activity and organizational context before taking action.

## Refreshing and errors

The dashboard and analytics pages provide refresh controls. Threat and alert filters reload when their filter value is changed or applied. If a request fails, check that the API is running, the configured API URL is reachable from the browser, and the account is authorized; then use **Retry**. An empty-state message means the API returned no records matching the current filter, not that sample rows were substituted.

The analytics endpoint reads generated report files, so its values update when the model pipeline regenerates those artifacts and the backend can read the new files. Threats, alerts, and investigation evidence are read from the prepared processed datasets exposed by the backend APIs. The browser does not execute model training.

## Current limitations

- The API currently returns a bounded page of results per request. The UI shows the current page and page size; full multi-page navigation is not yet implemented.
- GraphRAG uses evidence and explanations exposed through the alert endpoints. There is no standalone graph browsing endpoint in the current backend.
- Alert timestamps may be absent in the processed data.
- User registration availability depends on the backend database and its configured role data.