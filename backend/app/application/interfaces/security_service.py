from abc import ABC, abstractmethod
from datetime import timedelta
from typing import Any, Dict, Optional


class ISecurityService(ABC):
    """
    Abstract interface defining security primitives: password hashing, verification,
    and JWT token creation/decoding.
    """
    @abstractmethod
    def hash_password(self, password: str) -> str:
        pass

    @abstractmethod
    def verify_password(self, plain_password: str, hashed_password: str) -> bool:
        pass

    @abstractmethod
    def create_access_token(self, subject: str, role: str, expires_delta: Optional[timedelta] = None) -> str:
        pass

    @abstractmethod
    def create_refresh_token(self, subject: str, expires_delta: Optional[timedelta] = None) -> str:
        pass

    @abstractmethod
    def decode_token(self, token: str) -> Dict[str, Any]:
        pass
