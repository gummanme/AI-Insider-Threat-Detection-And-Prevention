from typing import AsyncGenerator, List
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession
import structlog

from backend.app.config import settings
from backend.app.domain.models.user import User, RoleName
from backend.app.domain.exceptions.auth import AuthException
from backend.app.application.interfaces.user_repository import IUserRepository
from backend.app.application.interfaces.security_service import ISecurityService
from backend.app.infrastructure.database.connection import async_session_maker
from backend.app.infrastructure.database.repositories import UserRepository
from backend.app.infrastructure.security.jwt_handler import SecurityService
from backend.app.application.interfaces.threat_repository import IThreatRepository
from backend.app.infrastructure.database.repositories.parquet_threat_repository import ParquetThreatRepository
from backend.app.application.interfaces.alert_repository import IAlertRepository
from backend.app.infrastructure.database.repositories.parquet_alert_repository import ParquetAlertRepository
from backend.app.application.interfaces.analytics_repository import IAnalyticsRepository
from backend.app.infrastructure.analytics.model_analytics_repository import ModelAnalyticsRepository
from pathlib import Path

logger = structlog.get_logger("app.api.dependencies")

# OAuth2 scheme config. TokenUrl points to the login route.
oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl=f"{settings.API_V1_STR}/auth/login"
)


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """
    FastAPI dependency that yields an async database session.
    Guarantees session closure and automatic transaction rollback upon errors.
    """
    async with async_session_maker() as session:
        try:
            yield session
        except Exception as e:
            logger.error("Transaction failed, rolling back session", error=str(e))
            await session.rollback()
            raise
        finally:
            await session.close()


def get_security_service() -> ISecurityService:
    """
    Dependency injection provider returning the concrete SecurityService.
    """
    return SecurityService()


def get_user_repository(session: AsyncSession = Depends(get_db_session)) -> IUserRepository:
    """
    Dependency injection provider returning the concrete UserRepository.
    """
    return UserRepository(session)


async def get_current_user(
    token: str = Depends(oauth2_scheme),
    user_repo: IUserRepository = Depends(get_user_repository),
    security_service: ISecurityService = Depends(get_security_service)
) -> User:
    """
    Dependency injecting the authenticated User matching the JWT bearer token.
    Raises HTTP 401 if validation fails.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    try:
        payload = security_service.decode_token(token)
        user_id = payload.get("sub")
        token_type = payload.get("type")
        
        # Ensure it is an access token, not a refresh token
        if user_id is None or token_type != "access":
            raise credentials_exception
            
    except AuthException as e:
        # Catch custom expired/invalid domain exceptions and convert to HTTP exceptions
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=e.message,
            headers={"WWW-Authenticate": "Bearer"},
        ) from e

    user = await user_repo.get_by_id(user_id)
    if user is None:
        raise credentials_exception
        
    return user


async def get_current_active_user(
    current_user: User = Depends(get_current_user)
) -> User:
    """
    Checks that the current user account is active.
    """
    if not current_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user account"
        )
    return current_user


class RoleChecker:
    """
    FastAPI dependency factory class enforcing Role-Based Access Control (RBAC).
    """
    def __init__(self, allowed_roles: List[RoleName]):
        self.allowed_roles = allowed_roles

    def __call__(
        self,
        current_user: User = Depends(get_current_active_user)
    ) -> User:
        if current_user.role is None or current_user.role.name not in self.allowed_roles:
            logger.warning(
                "Access denied: insufficient permissions",
                user_id=current_user.id,
                user_role=current_user.role.name.value if current_user.role else None,
                allowed_roles=[r.value for r in self.allowed_roles]
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to access this resource"
            )
        return current_user


# Threat, alert and analytics data is for analysts and administrators only; a plain `user` account gets 403.
require_analyst = RoleChecker([RoleName.ANALYST, RoleName.ADMIN])


def get_threat_repository() -> IThreatRepository:
    """
    Dependency injection provider returning the concrete ThreatRepository (Parquet).
    The file path is resolved relative to the project root.
    """
    project_root = Path(__file__).resolve().parent.parent.parent.parent.parent
    parquet_path = project_root / "datasets" / "processed" / "final_risk_scores.parquet"
    return ParquetThreatRepository(str(parquet_path))


def get_alert_repository() -> IAlertRepository:
    """
    Dependency injection provider returning the concrete AlertRepository (Parquet).
    """
    project_root = Path(__file__).resolve().parent.parent.parent.parent.parent
    risk_path = project_root / "datasets" / "processed" / "final_risk_scores.parquet"
    shap_path = project_root / "datasets" / "processed" / "shap_explanations.parquet"
    graph_path = project_root / "datasets" / "processed" / "graphrag_evidence.parquet"
    return ParquetAlertRepository(str(risk_path), str(shap_path), str(graph_path))


def get_analytics_repository() -> IAnalyticsRepository:
    """
    Dependency injection provider returning the concrete ModelAnalyticsRepository.
    Resolves the reports directory relative to the project root so the repository
    can locate pre-computed JSON metrics files regardless of working directory.
    """
    project_root = Path(__file__).resolve().parent.parent.parent.parent.parent
    reports_dir = project_root / "reports"
    return ModelAnalyticsRepository(str(reports_dir))
