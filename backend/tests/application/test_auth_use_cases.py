import pytest
import pytest_asyncio
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional

from backend.app.domain.models.user import User, Role, RoleName
from backend.app.domain.models.auth import RefreshToken
from backend.app.domain.exceptions.auth import (
    UserAlreadyExistsError,
    InvalidCredentialsError,
    InactiveUserError,
    TokenExpiredError,
    InvalidTokenError
)
from backend.app.application.interfaces.user_repository import IUserRepository
from backend.app.application.use_cases.auth import (
    RegisterUserUseCase,
    LoginUserUseCase,
    RefreshTokenUseCase
)
from backend.app.infrastructure.security.jwt_handler import SecurityService


class MockUserRepository(IUserRepository):
    """Memory-resident repository for auth unit testing."""
    def __init__(self):
        self.users: Dict[str, User] = {}
        self.roles: Dict[str, Role] = {}
        self.tokens: Dict[str, RefreshToken] = {}

    async def get_by_id(self, user_id: str) -> Optional[User]:
        return self.users.get(user_id)

    async def get_by_email(self, email: str) -> Optional[User]:
        for u in self.users.values():
            if u.email == email:
                return u
        return None

    async def create_user(self, user: User) -> User:
        self.users[user.id] = user
        return user

    async def create_role(self, role: Role) -> Role:
        self.roles[role.name.value] = role
        return role

    async def get_role_by_name(self, name: RoleName) -> Optional[Role]:
        return self.roles.get(name.value)

    async def save_refresh_token(self, refresh_token: RefreshToken) -> RefreshToken:
        self.tokens[refresh_token.token] = refresh_token
        return refresh_token

    async def get_refresh_token(self, token_str: str) -> Optional[RefreshToken]:
        return self.tokens.get(token_str)

    async def update_refresh_token(self, refresh_token: RefreshToken) -> RefreshToken:
        self.tokens[refresh_token.token] = refresh_token
        return refresh_token


@pytest.fixture
def mock_user_repo():
    return MockUserRepository()


@pytest.fixture
def security_service():
    return SecurityService()


@pytest.mark.asyncio
async def test_register_user_success(mock_user_repo, security_service):
    use_case = RegisterUserUseCase(mock_user_repo, security_service)
    email = "test@example.com"
    password = "securepassword"
    
    user = await use_case.execute(email, password, RoleName.USER)
    
    assert user.email == email
    assert user.is_active is True
    assert user.role is not None
    assert user.role.name == RoleName.USER
    assert security_service.verify_password(password, user.hashed_password)


@pytest.mark.asyncio
async def test_register_user_duplicate_email(mock_user_repo, security_service):
    use_case = RegisterUserUseCase(mock_user_repo, security_service)
    email = "test@example.com"
    password = "securepassword"
    
    # First write succeeds
    await use_case.execute(email, password, RoleName.USER)
    
    # Second write throws duplicate validation exception
    with pytest.raises(UserAlreadyExistsError):
        await use_case.execute(email, "anotherpassword", RoleName.USER)


@pytest.mark.asyncio
async def test_login_success(mock_user_repo, security_service):
    reg_use_case = RegisterUserUseCase(mock_user_repo, security_service)
    login_use_case = LoginUserUseCase(mock_user_repo, security_service)
    
    email = "login@example.com"
    password = "loginpass"
    await reg_use_case.execute(email, password, RoleName.ANALYST)
    
    tokens = await login_use_case.execute(email, password)
    
    assert tokens.access_token is not None
    assert tokens.refresh_token is not None
    
    payload = security_service.decode_token(tokens.access_token)
    assert payload["role"] == RoleName.ANALYST.value


@pytest.mark.asyncio
async def test_login_invalid_password(mock_user_repo, security_service):
    reg_use_case = RegisterUserUseCase(mock_user_repo, security_service)
    login_use_case = LoginUserUseCase(mock_user_repo, security_service)
    
    email = "login@example.com"
    password = "correctpass"
    await reg_use_case.execute(email, password, RoleName.USER)
    
    with pytest.raises(InvalidCredentialsError):
        await login_use_case.execute(email, "wrongpass")


@pytest.mark.asyncio
async def test_refresh_token_success(mock_user_repo, security_service):
    reg_use_case = RegisterUserUseCase(mock_user_repo, security_service)
    login_use_case = LoginUserUseCase(mock_user_repo, security_service)
    refresh_use_case = RefreshTokenUseCase(mock_user_repo, security_service)
    
    email = "refresh@example.com"
    password = "pass"
    await reg_use_case.execute(email, password, RoleName.USER)
    
    tokens = await login_use_case.execute(email, password)
    
    # Perform rotation
    new_tokens = await refresh_use_case.execute(tokens.refresh_token)
    assert new_tokens.access_token != tokens.access_token
    assert new_tokens.refresh_token != tokens.refresh_token
    
    # Assert old token is revoked
    old_db_token = await mock_user_repo.get_refresh_token(tokens.refresh_token)
    assert old_db_token.is_revoked is True
