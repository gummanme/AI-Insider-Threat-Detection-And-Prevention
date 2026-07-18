from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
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

logger = structlog.get_logger("app.api.v1.auth")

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


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(
    payload: UserRegisterRequest,
    session: AsyncSession = Depends(get_db_session),
    user_repo: IUserRepository = Depends(get_user_repository),
    security_service: ISecurityService = Depends(get_security_service)
):
    """
    Register a new user in the system.
    """
    use_case = RegisterUserUseCase(user_repo, security_service)
    try:
        user = await use_case.execute(
            email=payload.email,
            password=payload.password,
            role_name=payload.role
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
    session: AsyncSession = Depends(get_db_session),
    user_repo: IUserRepository = Depends(get_user_repository),
    security_service: ISecurityService = Depends(get_security_service)
):
    """
    Authenticate user credentials and issue active token pair.
    """
    use_case = LoginUserUseCase(user_repo, security_service)
    try:
        token_pair = await use_case.execute(
            email=payload.email,
            password=payload.password
        )
        # Commit to persist the new refresh token record
        await session.commit()
        logger.info("User logged in successfully", email=payload.email)
        return token_pair
    except InvalidCredentialsError as e:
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
