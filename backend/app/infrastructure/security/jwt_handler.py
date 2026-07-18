from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
import uuid
import bcrypt
import jwt
import structlog

from backend.app.config import settings
from backend.app.domain.exceptions.auth import TokenExpiredError, InvalidTokenError
from backend.app.application.interfaces.security_service import ISecurityService

logger = structlog.get_logger("app.infrastructure.security")


class SecurityService(ISecurityService):
    """
    Concrete implementation of security operations (bcrypt and PyJWT)
    implementing ISecurityService.
    """
    def hash_password(self, password: str) -> str:
        salt = bcrypt.gensalt()
        hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
        return hashed.decode("utf-8")

    def verify_password(self, plain_password: str, hashed_password: str) -> bool:
        try:
            return bcrypt.checkpw(
                plain_password.encode("utf-8"),
                hashed_password.encode("utf-8")
            )
        except Exception as e:
            logger.error("Failed password verification checks", error=str(e))
            return False

    def create_access_token(self, subject: str, role: str, expires_delta: Optional[timedelta] = None) -> str:
        now = datetime.now(timezone.utc)
        if expires_delta:
            expire = now + expires_delta
        else:
            expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
        
        payload = {
            "sub": subject,
            "role": role,
            "exp": int(expire.timestamp()),
            "iat": int(now.timestamp()),
            "jti": str(uuid.uuid4()),  # Guarantee cryptographic uniqueness
            "type": "access"
        }
        return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)

    def create_refresh_token(self, subject: str, expires_delta: Optional[timedelta] = None) -> str:
        now = datetime.now(timezone.utc)
        if expires_delta:
            expire = now + expires_delta
        else:
            expire = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
            
        payload = {
            "sub": subject,
            "exp": int(expire.timestamp()),
            "iat": int(now.timestamp()),
            "jti": str(uuid.uuid4()),  # Guarantee cryptographic uniqueness
            "type": "refresh"
        }
        return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)

    def decode_token(self, token: str) -> Dict[str, Any]:
        try:
            payload = jwt.decode(
                token,
                settings.SECRET_KEY,
                algorithms=[settings.ALGORITHM]
            )
            return payload
        except jwt.ExpiredSignatureError as e:
            logger.warning("Token decoding failed: expired signature")
            raise TokenExpiredError("Token signature has expired") from e
        except jwt.InvalidTokenError as e:
            logger.warning("Token decoding failed: invalid token signature")
            raise InvalidTokenError("Token is malformed or invalid") from e
