from enum import Enum
from typing import Optional
from pydantic import BaseModel, EmailStr, Field, ConfigDict


class RoleName(str, Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    USER = "user"


class Role(BaseModel):
    id: str
    name: RoleName
    description: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class User(BaseModel):
    id: str
    email: EmailStr
    hashed_password: str
    is_active: bool = True
    role_id: str
    role: Optional[Role] = None

    model_config = ConfigDict(from_attributes=True)
