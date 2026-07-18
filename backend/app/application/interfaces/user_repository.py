from abc import ABC, abstractmethod
from typing import Optional
from backend.app.domain.models.user import User, Role, RoleName
from backend.app.domain.models.auth import RefreshToken


class IUserRepository(ABC):
    """
    Abstract interface defining persistence operations for Users, Roles,
    and RefreshTokens.
    """
    @abstractmethod
    async def get_by_id(self, user_id: str) -> Optional[User]:
        pass

    @abstractmethod
    async def get_by_email(self, email: str) -> Optional[User]:
        pass

    @abstractmethod
    async def create_user(self, user: User) -> User:
        pass

    @abstractmethod
    async def create_role(self, role: Role) -> Role:
        pass

    @abstractmethod
    async def get_role_by_name(self, name: RoleName) -> Optional[Role]:
        pass

    @abstractmethod
    async def save_refresh_token(self, refresh_token: RefreshToken) -> RefreshToken:
        pass

    @abstractmethod
    async def get_refresh_token(self, token_str: str) -> Optional[RefreshToken]:
        pass

    @abstractmethod
    async def update_refresh_token(self, refresh_token: RefreshToken) -> RefreshToken:
        pass
