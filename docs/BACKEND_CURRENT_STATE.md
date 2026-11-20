# Current Backend State - AI Insider Threat Detection

This document summarizes the existing state of the backend before implementing the ML model integrations and primary application endpoints.

## 1. Existing Directory Structure
The backend strictly adheres to a **Clean Architecture** pattern, enforcing separation of concerns:
- `app/domain/`: Core business models and exceptions (e.g., `user.py`, `auth.py`, `alert.py`).
- `app/application/`: Application logic and use cases (e.g., `use_cases/auth.py`).
- `app/infrastructure/`: External integrations, database config, ML logic, and security logic (`jwt_handler.py`, DB engines).
- `app/presentation/`: FastAPI routes and middleware (`api/v1/`).

## 2. Current FastAPI Application Entry Point
The entry point is located at `backend/app/main.py`.
It successfully initializes:
- `FastAPI` instance.
- A `lifespan` manager that tests PostgreSQL connectivity on boot (`SELECT 1`).
- `CORSMiddleware` reading allowed origins from settings.
- `LoggingMiddleware` for structured request/response logging.

## 3. Existing API Routes
- **Health:** `GET /health`
- **Auth:**
  - `POST /api/v1/auth/register`
  - `POST /api/v1/auth/login`
  - `POST /api/v1/auth/refresh`
  - `GET /api/v1/auth/me`

## 4. Existing Database Configuration
- **Engine:** `postgresql+asyncpg` (Async PostgreSQL)
- **Settings:** Connected via `backend/app/config.py`.
- **Migrations:** Managed via Alembic (`backend/alembic/`).

## 5. Authentication / JWT Implementation
Fully implemented. The backend uses `pyjwt` and `bcrypt`. Passwords are encrypted, and the system issues short-lived `access_token`s (30 mins) paired with `refresh_token`s (7 days) configured via `backend/app/infrastructure/security/jwt_handler.py`.

## 6. Existing Models / Schemas
- **User Models:** `UserRegisterRequest`, `UserLoginRequest`, `UserResponse`, `RoleResponse`.
- **Auth Models:** `TokenPair`, `RoleName` enum (`USER`, `ADMIN`, etc.).
- **Placeholders:** Domain models for `alert.py`, `threat.py`, and `graph.py` exist but lack domain implementation.

## 7. Configuration / `.env` Usage
Managed perfectly via `pydantic-settings` (`backend/app/config.py`). It defines `PROJECT_NAME`, `ENV`, `DATABASE_URL`, `SECRET_KEY`, and `ALLOWED_ORIGINS`, mapping natively to a local `.env` file.

## 8. Existing Dependencies
Defined in `backend/requirements.txt`:
- Core: `fastapi`, `uvicorn`, `pydantic`.
- DB: `sqlalchemy`, `asyncpg`, `alembic`.
- Security: `pyjwt`, `bcrypt`.
- Logging/Testing: `structlog`, `pytest`, `httpx`.

## 9. Existing Frontend Structure
Located in `frontend/`. It is a React 18 application built with Vite (`package.json`, `vite.config.ts`), written in TypeScript. Core scaffolding directories exist: `pages`, `components`, `hooks`, `context`, `services`.

## 10. Existing Docker Configuration
A comprehensive `docker-compose.yml` sits at the project root, along with isolated `Dockerfile` and `.dockerignore` files for both backend and frontend layers.

## 11. Implemented vs Placeholders
- **Implemented:** Clean Architecture scaffolding, DB connectivity, Auth Routes (Login, Register, Refresh, Me), Structlog integration, CORS.
- **Empty / Placeholders:** The actual ML inference pipelines, Alert management, Threat dashboards, and Graph topology visualization APIs (`alerts.py`, `threats.py`, `graph.py`) are essentially placeholders needing to be wired up to the verified datasets.

## 12. Verified AI Artifacts
All essential datasets and serialized models generated in previous stages were successfully located:
- ✅ `models/isolation_forest.pkl`
- ✅ `models/lstm_autoencoder.pt`
- ✅ `models/gnn_model.pt`
- ✅ `datasets/processed/final_risk_scores.parquet`
- ✅ `datasets/processed/shap_explanations.parquet`
- ✅ `datasets/processed/graphrag_evidence.parquet`

---

## Conclusion

### READY Components
- Authentication system (JWT)
- Database schema structure (SQLAlchemy / Alembic)
- API configuration (FastAPI, Pydantic, Structlog)
- Frontend React Scaffold
- AI Models and Datasets

### MISSING Components
- Endpoints serving the processed `final_risk_scores.parquet` data to the frontend (Threat API).
- Endpoints serving GraphRAG evidence and SHAP explainability (Alerts/Explain API).
- Endpoints serving Graph neighborhood topology for UI visualization (Graph API).
- Frontend UI implementation to visualize this data.

### Recommended Next Implementation Order
1. Implement the **Threats API** (`threats.py`) to serve the top anomalous users/sessions from the `final_risk_scores` dataset.
2. Implement the **Alerts & Explain API** (`alerts.py`) to expose GraphRAG contextual explanations and SHAP values.
3. Implement the **Graph API** (`graph.py`) to serve `gnn_nodes` and `gnn_edges` structure to the frontend.
4. Implement the React frontend components to consume these APIs.

**OVERALL RESULT: PASS**
