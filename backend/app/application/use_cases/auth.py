import uuid
from datetime import datetime, timedelta, timezone
from backend.app.domain.models.user import User, Role, RoleName
from backend.app.domain.models.auth import RefreshToken, TokenPair
from backend.app.domain.exceptions.auth import (
    UserAlreadyExistsError,
    InvalidCredentialsError,
    InactiveUserError,
    InvalidTokenError,
    TokenExpiredError,
    UserNotFoundError
)
from backend.app.application.interfaces.user_repository import IUserRepository
from backend.app.application.interfaces.security_service import ISecurityService


class RegisterUserUseCase:
    """
    Orchestration logic to register a new user in the system.
    """
    def __init__(self, user_repo: IUserRepository, security_service: ISecurityService):
        self.user_repo = user_repo
        self.security_service = security_service

    async def execute(self, email: str, password: str, role_name: RoleName = RoleName.USER) -> User:
        # Check if user already exists
        existing_user = await self.user_repo.get_by_email(email)
        if existing_user:
            raise UserAlreadyExistsError(f"User with email {email} already exists")

        # Fetch requested role. If not found, create a default role
        role = await self.user_repo.get_role_by_name(role_name)
        if not role:
            # If default roles aren't seeded yet, generate one dynamically
            role = Role(
                id=str(uuid.uuid4()),
                name=role_name,
                description=f"Standard {role_name.value} role"
            )
            role = await self.user_repo.create_role(role)

        # Hash password and create user
        hashed_password = self.security_service.hash_password(password)
        new_user = User(
            id=str(uuid.uuid4()),
            email=email,
            hashed_password=hashed_password,
            is_active=True,
            role_id=role.id,
            role=role
        )
        
        return await self.user_repo.create_user(new_user)


class LoginUserUseCase:
    """
    Orchestration logic to authenticate credentials and issue access/refresh tokens.
    """
    def __init__(self, user_repo: IUserRepository, security_service: ISecurityService):
        self.user_repo = user_repo
        self.security_service = security_service

    async def execute(self, email: str, password: str) -> TokenPair:
        # Fetch user
        user = await self.user_repo.get_by_email(email)
        if not user:
            raise InvalidCredentialsError()

        # Verify password
        if not self.security_service.verify_password(password, user.hashed_password):
            raise InvalidCredentialsError()

        # Check active status
        if not user.is_active:
            raise InactiveUserError()

        # Create token pair
        assert user.role is not None
        access_token = self.security_service.create_access_token(
            subject=user.id,
            role=user.role.name.value
        )
        refresh_token_str = self.security_service.create_refresh_token(subject=user.id)

        # Save refresh token entity to database
        # Default expiration from configuration setting env
        from backend.app.config import settings
        expires_at = datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        
        db_refresh_token = RefreshToken(
            id=str(uuid.uuid4()),
            token=refresh_token_str,
            user_id=user.id,
            expires_at=expires_at.replace(tzinfo=None),  # Store naive datetime in DB
            is_revoked=False
        )
        await self.user_repo.save_refresh_token(db_refresh_token)

        return TokenPair(
            access_token=access_token,
            refresh_token=refresh_token_str
        )


class RefreshTokenUseCase:
    """
    Orchestration logic to rotate token sessions.
    """
    def __init__(self, user_repo: IUserRepository, security_service: ISecurityService):
        self.user_repo = user_repo
        self.security_service = security_service

    async def execute(self, refresh_token_str: str) -> TokenPair:
        # Decode and validate refresh token structure
        payload = self.security_service.decode_token(refresh_token_str)
        user_id = payload.get("sub")
        if not user_id:
            raise InvalidTokenError("Missing token subject")

        # Fetch token record from database
        db_token = await self.user_repo.get_refresh_token(refresh_token_str)
        if not db_token or db_token.is_revoked:
            raise InvalidTokenError("Token is invalid or has been revoked")

        # Check expiration date
        if db_token.expires_at < datetime.now(timezone.utc).replace(tzinfo=None):
            raise TokenExpiredError("Refresh token has expired")

        # Fetch user
        user = await self.user_repo.get_by_id(user_id)
        if not user or not user.is_active:
            raise InactiveUserError()

        # Revoke current token (Token rotation pattern)
        db_token.is_revoked = True
        await self.user_repo.update_refresh_token(db_token)

        # Generate new credentials
        assert user.role is not None
        new_access_token = self.security_service.create_access_token(
            subject=user.id,
            role=user.role.name.value
        )
        new_refresh_token_str = self.security_service.create_refresh_token(subject=user.id)

        from backend.app.config import settings
        new_expires_at = datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

        new_db_token = RefreshToken(
            id=str(uuid.uuid4()),
            token=new_refresh_token_str,
            user_id=user.id,
            expires_at=new_expires_at.replace(tzinfo=None),
            is_revoked=False
        )
        await self.user_repo.save_refresh_token(new_db_token)

        return TokenPair(
            access_token=new_access_token,
            refresh_token=new_refresh_token_str
        )
