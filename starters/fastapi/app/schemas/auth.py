"""Pydantic request/response schemas — validation at the trust boundary.

Security philosophy:
- never trust client input: every inbound payload is validated by Pydantic v2
  with explicit types, length bounds, and format constraints before use.
- responses are explicit models so internal fields (e.g. password_hash) can
  never be accidentally serialized to clients.

OWASP refs: A03:2021 Injection (strict input), A04:2021 Insecure Design.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")  # reject unexpected fields

    email: EmailStr
    # Length floor of 12 per OWASP ASVS; cap prevents resource-exhaustion via
    # arbitrarily long Argon2 inputs.
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    refresh_token: str = Field(min_length=1, max_length=4096)


class UserPublic(BaseModel):
    """Client-safe projection of a user. Never includes password_hash."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    email: EmailStr
    role: str


class MessageResponse(BaseModel):
    message: str
