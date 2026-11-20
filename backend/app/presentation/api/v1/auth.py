from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession
import structlog

from backend.app.domain.models.user import RoleName
from backend.app.domain.models.auth import TokenPair
from backend.app.domain.exceptions.auth import (
    UserAlreadyExistsError,
    InvalidCredentialsError,
    InactiveUserError,
    InvalidTokenError,
    TokenExpiredError
)
from backend.app.application.use_cases.auth import (
    RegisterUserUseCase,
    LoginUserUseCase,
    RefreshTokenUseCase
)
from backend.app.presentation.api.dependencies import (
    get_db_session,
    get_user_repository,
    get_security_service,
    get_current_active_user
)
from backend.app.application.interfaces.user_repository import IUserRepository
from backend.app.application.interfaces.security_service import ISecurityService

from backend.app.config import settings
from backend.app.infrastructure.redis.stores import MemoryAuthThrottle

logger = structlog.get_logger("app.api.v1.auth")

# Used only when the IAM layer (and its Redis) is not running; otherwise the shared Redis throttle is used.
_fallback_throttle = MemoryAuthThrottle(settings.AUTH_MAX_FAILURES, settings.AUTH_FAILURE_WINDOW_SECONDS)


def _login_throttle(request: Request):
    rt = getattr(request.app.state, "iam", None)
    return rt.container.auth_throttle if rt is not None else _fallback_throttle

router = APIRouter(prefix="/auth", tags=["Authentication"])


class UserRegisterRequest(BaseModel):
    email: EmailStr
    password: str
    role: RoleName = RoleName.USER


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenRefreshRequest(BaseModel):
    refresh_token: str


class RoleResponse(BaseModel):
    id: str
    name: RoleName
    description: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class UserResponse(BaseModel):
    id: str
    email: EmailStr
    is_active: bool
    role: Optional[RoleResponse] = None

    model_config = ConfigDict(from_attributes=True)


@router.get("/config")
async def auth_config():
    """Public: tells the sign-in page whether self-registration is offered."""
    return {"self_registration": bool(settings.ALLOW_SELF_REGISTRATION)}


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(
    payload: UserRegisterRequest,
    session: AsyncSession = Depends(get_db_session),
    user_repo: IUserRepository = Depends(get_user_repository),
    security_service: ISecurityService = Depends(get_security_service)
):
    """
    Register a new user in the system.

    Disabled unless ALLOW_SELF_REGISTRATION is true. A self-registered account always gets the plain `user` role,
    whatever the request asks for: analyst/admin accounts are created or promoted by an administrator
    (scripts/manage_legacy_users.py).
    """
    if not settings.ALLOW_SELF_REGISTRATION:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Self-registration is disabled. Ask an administrator for an analyst account."
        )
    if payload.role != RoleName.USER:
        logger.warning("Self-registration requested an elevated role; assigning 'user'",
                       requested_role=payload.role.value)
    use_case = RegisterUserUseCase(user_repo, security_service)
    try:
        user = await use_case.execute(
            email=payload.email,
            password=payload.password,
            role_name=RoleName.USER
        )
        # Commit the transaction to save user and any dynamic role configurations
        await session.commit()
        logger.info("New user registered successfully", user_id=user.id, email=user.email)
        return user
    except UserAlreadyExistsError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=e.message
        ) from e


@router.post("/login", response_model=TokenPair)
async def login(
    payload: UserLoginRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    user_repo: IUserRepository = Depends(get_user_repository),
    security_service: ISecurityService = Depends(get_security_service)
):
    """
    Authenticate user credentials and issue active token pair.
    Repeated failures for one e-mail address are refused with 429 for a while (see AUTH_MAX_FAILURES).
    """
    throttle = _login_throttle(request)
    key = f"legacy:{payload.email.lower()}"
    wait = await throttle.blocked(key)
    if wait:
        logger.warning("Legacy login throttled", email=payload.email, retry_after_seconds=wait)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed attempts. Try again in {wait} seconds.",
            headers={"Retry-After": str(wait)},
        )
    use_case = LoginUserUseCase(user_repo, security_service)
    try:
        token_pair = await use_case.execute(
            email=payload.email,
            password=payload.password
        )
        # Commit to persist the new refresh token record
        await session.commit()
        await throttle.clear(key)
        logger.info("User logged in successfully", email=payload.email)
        return token_pair
    except InvalidCredentialsError as e:
        await throttle.fail(key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=e.message
        ) from e
    except InactiveUserError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=e.message
        ) from e


@router.post("/refresh", response_model=TokenPair)
async def refresh_tokens(
    payload: TokenRefreshRequest,
    session: AsyncSession = Depends(get_db_session),
    user_repo: IUserRepository = Depends(get_user_repository),
    security_service: ISecurityService = Depends(get_security_service)
):
    """
    Rotate expired token sessions.
    """
    use_case = RefreshTokenUseCase(user_repo, security_service)
    try:
        token_pair = await use_case.execute(refresh_token_str=payload.refresh_token)
        # Commit to save old token revocation and new token creation
        await session.commit()
        logger.info("Session token rotated successfully")
        return token_pair
    except (InvalidTokenError, TokenExpiredError) as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=e.message
        ) from e
    except InactiveUserError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=e.message
        ) from e


@router.get("/me", response_model=UserResponse)
async def get_me(
    current_user: UserResponse = Depends(get_current_active_user)
):
    """
    Retrieve authenticated user details.
    """
    return current_user
