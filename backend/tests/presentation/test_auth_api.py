import pytest
import pytest_asyncio
from fastapi import status
from httpx import AsyncClient
from unittest.mock import AsyncMock

from backend.app.main import app
from backend.app.domain.models.user import RoleName
from backend.app.presentation.api.dependencies import get_user_repository, get_db_session
from backend.tests.application.test_auth_use_cases import MockUserRepository


@pytest.fixture
def mock_repo():
    return MockUserRepository()


@pytest.fixture(autouse=True)
def setup_dependency_overrides(mock_repo):
    """
    Overrides live database and repository dependencies with mocked memory instances
    specifically for API route testing.
    """
    mock_session = AsyncMock()
    
    app.dependency_overrides[get_db_session] = lambda: mock_session
    app.dependency_overrides[get_user_repository] = lambda: mock_repo
    
    yield
    
    app.dependency_overrides.clear()


@pytest.fixture
def self_registration(monkeypatch):
    from backend.app.config import settings
    monkeypatch.setattr(settings, "ALLOW_SELF_REGISTRATION", True)


@pytest.mark.asyncio
async def test_api_register_user_success(client: AsyncClient, self_registration):
    payload = {
        "email": "api_test@example.com",
        "password": "api_password",
        "role": RoleName.USER.value
    }

    response = await client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == status.HTTP_201_CREATED

    data = response.json()
    assert data["email"] == payload["email"]
    assert "hashed_password" not in data  # Ensure sensitive data is not returned


@pytest.mark.asyncio
async def test_api_register_is_disabled_by_default(client: AsyncClient):
    response = await client.post("/api/v1/auth/register",
                                 json={"email": "nobody@example.com", "password": "x" * 12})
    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert (await client.get("/api/v1/auth/config")).json() == {"self_registration": False}


@pytest.mark.asyncio
async def test_api_register_ignores_requested_admin_role(client: AsyncClient, self_registration):
    response = await client.post("/api/v1/auth/register",
                                 json={"email": "climber@example.com", "password": "x" * 12, "role": "admin"})
    assert response.status_code == status.HTTP_201_CREATED
    assert response.json()["role"]["name"] == RoleName.USER.value


@pytest.mark.asyncio
async def test_api_login_is_throttled_after_repeated_failures(client: AsyncClient):
    from backend.app.config import settings
    payload = {"email": "throttle-target@example.com", "password": "wrong"}
    codes = [(await client.post("/api/v1/auth/login", json=payload)).status_code
             for _ in range(settings.AUTH_MAX_FAILURES + 1)]
    assert codes[:-1] == [status.HTTP_401_UNAUTHORIZED] * settings.AUTH_MAX_FAILURES
    assert codes[-1] == status.HTTP_429_TOO_MANY_REQUESTS


@pytest.mark.asyncio
async def test_plain_user_cannot_read_threat_data(client: AsyncClient):
    from backend.app.domain.models.user import Role, User
    from backend.app.presentation.api.dependencies import get_current_active_user
    app.dependency_overrides[get_current_active_user] = lambda: User(
        id="u1", email="plain@example.com", hashed_password="h", is_active=True, role_id="r",
        role=Role(id="r", name=RoleName.USER))
    for path in ("/api/v1/threats", "/api/v1/alerts", "/api/v1/analytics/models"):
        assert (await client.get(path)).status_code == status.HTTP_403_FORBIDDEN, path


@pytest.mark.asyncio
async def test_api_login_success(client: AsyncClient, mock_repo):
    # Seed user in our overridden repository
    from backend.app.application.use_cases.auth import RegisterUserUseCase
    from backend.app.infrastructure.security.jwt_handler import SecurityService
    
    reg_use_case = RegisterUserUseCase(mock_repo, SecurityService())
    await reg_use_case.execute(
        email="api_login@example.com",
        password="login_password",
        role_name=RoleName.ADMIN
    )
    
    payload = {
        "email": "api_login@example.com",
        "password": "login_password"
    }
    
    response = await client.post("/api/v1/auth/login", json=payload)
    assert response.status_code == status.HTTP_200_OK
    
    data = response.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"


@pytest.mark.asyncio
async def test_api_login_invalid_credentials(client: AsyncClient):
    payload = {
        "email": "nonexistent@example.com",
        "password": "some_password"
    }
    
    response = await client.post("/api/v1/auth/login", json=payload)
    assert response.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.asyncio
async def test_api_get_me_unauthorized(client: AsyncClient):
    # Fetch profile without attaching Authorization header
    response = await client.get("/api/v1/auth/me")
    assert response.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.asyncio
async def test_api_get_me_authorized_success(client: AsyncClient, mock_repo):
    # Seed and log in user to get valid token
    from backend.app.application.use_cases.auth import RegisterUserUseCase, LoginUserUseCase
    from backend.app.infrastructure.security.jwt_handler import SecurityService
    
    security = SecurityService()
    reg_use_case = RegisterUserUseCase(mock_repo, security)
    login_use_case = LoginUserUseCase(mock_repo, security)
    
    user = await reg_use_case.execute(
        email="api_me@example.com",
        password="me_password",
        role_name=RoleName.USER
    )
    
    tokens = await login_use_case.execute(
        email="api_me@example.com",
        password="me_password"
    )
    
    # Request profile with Authorization header
    headers = {"Authorization": f"Bearer {tokens.access_token}"}
    response = await client.get("/api/v1/auth/me", headers=headers)
    
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["id"] == user.id
    assert data["email"] == user.email
