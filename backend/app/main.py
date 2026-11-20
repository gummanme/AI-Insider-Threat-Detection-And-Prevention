from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
import structlog

from backend.app.config import settings
from backend.app.infrastructure.logging.logger import setup_logging
from backend.app.infrastructure.database.connection import engine
from backend.app.presentation.api.middleware import LoggingMiddleware

# Initialize logging on startup
setup_logging()
logger = structlog.get_logger("app.main")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup actions
    logger.info("Backend service startup initialized")
    try:
        # Verify db connection health
        async with engine.connect() as conn:
            # Executes a simple query to assert PostgreSQL connectivity
            await conn.execute(text("SELECT 1"))
        logger.info("PostgreSQL database connection verified successfully")
    except Exception as e:
        logger.critical(
            "PostgreSQL database connection validation failed on startup",
            error=str(e)
        )
    
    # IAM / automated-prevention layer (needs Redis; degrades gracefully when unavailable)
    from backend.app.infrastructure.iam.bootstrap import init_iam, shutdown_iam
    await init_iam(app)

    yield

    # Shutdown actions
    await shutdown_iam(app)
    logger.info("Backend service shutdown initiated")
    await engine.dispose()
    logger.info("PostgreSQL database engine connection pool disposed")


app = FastAPI(
    title=settings.PROJECT_NAME,
    debug=settings.DEBUG,
    version="1.0.0",
    lifespan=lifespan
)

# Apply CORS middleware
origins = settings.ALLOWED_ORIGINS
if isinstance(origins, str):
    origins = [origins]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Apply custom logging middleware
app.add_middleware(LoggingMiddleware)

# Register routers
from backend.app.presentation.api.v1.auth import router as auth_router
from backend.app.presentation.api.v1.threats import router as threats_router
from backend.app.presentation.api.v1.alerts import router as alerts_router
from backend.app.presentation.api.v1.analytics import router as analytics_router

app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(threats_router, prefix=settings.API_V1_STR)
app.include_router(alerts_router, prefix=settings.API_V1_STR)
app.include_router(analytics_router, prefix=settings.API_V1_STR)

# IAM + automated prevention layer
from backend.app.presentation.api.v1.iam import compat as iam_compat
from backend.app.presentation.api.v1.iam import employee as iam_employee
from backend.app.presentation.api.v1.iam import identity as iam_identity
from backend.app.presentation.api.v1.iam import soc as iam_soc
from backend.app.presentation.api.v1.iam import incidents as iam_incidents
from backend.app.presentation.api.v1.iam import risk as iam_risk
from backend.app.presentation.api.v1.iam.deps import install_error_handlers

install_error_handlers(app)
app.include_router(iam_employee.router, prefix=settings.API_V1_STR)
app.include_router(iam_incidents.router, prefix=settings.API_V1_STR)   # before /soc routes (Phase C3)
app.include_router(iam_risk.router, prefix=settings.API_V1_STR)        # risk history (Phase C4)
app.include_router(iam_soc.router, prefix=settings.API_V1_STR)
app.include_router(iam_identity.router, prefix=settings.API_V1_STR)
app.include_router(iam_compat.router)   # /api/alerts, /api/activity (dashboard contract)

# Detection model in SHADOW mode (Phase B): scores and records, never alerts or enforces
from backend.app.presentation.api.v1.detection import router as detection_router
app.include_router(detection_router, prefix=settings.API_V1_STR)

import pathlib
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

_project_root = pathlib.Path(__file__).resolve().parent.parent.parent
_dashboard_html = _project_root / "dashboard" / "index.html"
_reports_dir = _project_root / "reports"

if _reports_dir.exists():
    app.mount("/reports", StaticFiles(directory=str(_reports_dir)), name="reports")

@app.get("/", tags=["Dashboard"])
@app.get("/dashboard", tags=["Dashboard"])
async def serve_dashboard():
    """Serves the interactive Deep Learning Threat Detection HTML Dashboard."""
    if _dashboard_html.exists():
        return FileResponse(str(_dashboard_html))
    return {"message": "AI Insider Threat Detection System API", "status": "running"}

_soc_html = _project_root / "dashboard" / "soc.html"


@app.get("/soc", tags=["Dashboard"])
async def serve_soc_console():
    """Serves the SOC console (Alerts / Prevention / Login approval). Requires a SOC login."""
    if _soc_html.exists():
        return FileResponse(str(_soc_html), headers={"Cache-Control": "no-cache"})
    return {"message": "SOC console not found", "path": str(_soc_html)}


@app.get("/health", tags=["Health"])
async def health_check():
    """
    Health check endpoint to monitor application status and configuration setup.
    """
    return {
        "status": "healthy",
        "project": settings.PROJECT_NAME,
        "environment": settings.ENV,
        "debug_mode": settings.DEBUG
    }
