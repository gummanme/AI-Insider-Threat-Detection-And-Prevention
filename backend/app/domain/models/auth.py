from datetime import datetime
from pydantic import BaseModel, ConfigDict


class RefreshToken(BaseModel):
    id: str
    token: str
    user_id: str
    expires_at: datetime
    is_revoked: bool = False

    model_config = ConfigDict(from_attributes=True)


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
