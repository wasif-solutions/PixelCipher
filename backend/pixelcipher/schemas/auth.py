"""Authentication schemas for sign-up, login, and user context (FR-9)."""

from datetime import datetime
import uuid

from pydantic import BaseModel, Field


class SignupRequest(BaseModel):
    """Account registration payload."""

    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class LoginRequest(BaseModel):
    """Login credentials payload."""

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class UserOut(BaseModel):
    """Public user representation (never includes password hash)."""

    id: uuid.UUID
    username: str
    created_at: datetime

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    """JWT bearer token response on successful login."""

    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserOut
