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


@pytest.mark.asyncio
async def test_api_register_user_success(client: AsyncClient):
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
