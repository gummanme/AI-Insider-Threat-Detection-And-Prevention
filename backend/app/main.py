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
    
    yield
    
    # Shutdown actions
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
app.include_router(auth_router, prefix=settings.API_V1_STR)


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
