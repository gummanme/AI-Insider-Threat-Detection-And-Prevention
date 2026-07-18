import uuid
from typing import Optional
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from backend.app.domain.models.user import User, Role, RoleName
from backend.app.domain.models.auth import RefreshToken
from backend.app.application.interfaces.user_repository import IUserRepository
from backend.app.infrastructure.database.models import UserDB, RoleDB, RefreshTokenDB


class UserRepository(IUserRepository):
    """
    Asynchronous repository implementation for User, Role, and Token operations
    using SQLAlchemy 2.0.
    """
    def __init__(self, session: AsyncSession):
        self.session = session

    def _to_domain_role(self, db_role: RoleDB) -> Role:
        return Role(
            id=str(db_role.id),
            name=RoleName(db_role.name),
            description=db_role.description
        )

    def _to_domain_user(self, db_user: UserDB) -> User:
        return User(
            id=str(db_user.id),
            email=db_user.email,
            hashed_password=db_user.hashed_password,
            is_active=db_user.is_active,
            role_id=str(db_user.role_id),
            role=self._to_domain_role(db_user.role) if db_user.role else None
        )

    def _to_domain_refresh_token(self, db_token: RefreshTokenDB) -> RefreshToken:
        return RefreshToken(
            id=str(db_token.id),
            token=db_token.token,
            user_id=str(db_token.user_id),
            expires_at=db_token.expires_at,
            is_revoked=db_token.is_revoked
        )

    async def get_by_id(self, user_id: str) -> Optional[User]:
        try:
            user_uuid = uuid.UUID(user_id)
        except ValueError:
            return None
        
        stmt = (
            select(UserDB)
            .options(joinedload(UserDB.role))
            .where(UserDB.id == user_uuid)
        )
        result = await self.session.execute(stmt)
        db_user = result.scalar_one_or_none()
        return self._to_domain_user(db_user) if db_user else None

    async def get_by_email(self, email: str) -> Optional[User]:
        stmt = (
            select(UserDB)
            .options(joinedload(UserDB.role))
            .where(UserDB.email == email)
        )
        result = await self.session.execute(stmt)
        db_user = result.scalar_one_or_none()
        return self._to_domain_user(db_user) if db_user else None

    async def create_user(self, user: User) -> User:
        db_user = UserDB(
            id=uuid.UUID(user.id),
            email=user.email,
            hashed_password=user.hashed_password,
            is_active=user.is_active,
            role_id=uuid.UUID(user.role_id)
        )
        self.session.add(db_user)
        await self.session.flush()  # Populates relationships if loaded
        
        # Load the role details to return a complete domain model
        stmt = (
            select(UserDB)
            .options(joinedload(UserDB.role))
            .where(UserDB.id == db_user.id)
        )
        result = await self.session.execute(stmt)
        db_user_loaded = result.scalar_one()
        return self._to_domain_user(db_user_loaded)

    async def create_role(self, role: Role) -> Role:
        db_role = RoleDB(
            id=uuid.UUID(role.id),
            name=role.name.value,
            description=role.description
        )
        self.session.add(db_role)
        await self.session.flush()
        return self._to_domain_role(db_role)

    async def get_role_by_name(self, name: RoleName) -> Optional[Role]:
        stmt = select(RoleDB).where(RoleDB.name == name.value)
        result = await self.session.execute(stmt)
        db_role = result.scalar_one_or_none()
        return self._to_domain_role(db_role) if db_role else None

    async def save_refresh_token(self, refresh_token: RefreshToken) -> RefreshToken:
        db_token = RefreshTokenDB(
            id=uuid.UUID(refresh_token.id),
            token=refresh_token.token,
            user_id=uuid.UUID(refresh_token.user_id),
            expires_at=refresh_token.expires_at,
            is_revoked=refresh_token.is_revoked
        )
        self.session.add(db_token)
        await self.session.flush()
        return self._to_domain_refresh_token(db_token)

    async def get_refresh_token(self, token_str: str) -> Optional[RefreshToken]:
        stmt = select(RefreshTokenDB).where(RefreshTokenDB.token == token_str)
        result = await self.session.execute(stmt)
        db_token = result.scalar_one_or_none()
        return self._to_domain_refresh_token(db_token) if db_token else None

    async def update_refresh_token(self, refresh_token: RefreshToken) -> RefreshToken:
        token_uuid = uuid.UUID(refresh_token.id)
        stmt = select(RefreshTokenDB).where(RefreshTokenDB.id == token_uuid)
        result = await self.session.execute(stmt)
        db_token = result.scalar_one_or_none()
        if db_token:
            db_token.is_revoked = refresh_token.is_revoked
            await self.session.flush()
            return self._to_domain_refresh_token(db_token)
        raise ValueError(f"Refresh token not found: {refresh_token.id}")
