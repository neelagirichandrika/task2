"""
Pydantic request/response validation schemas.

Security principles:
- Validate every input strictly before business logic or database access.
- Reject unexpected extra fields (extra="forbid") to prevent mass-assignment attacks.
- Never include password_hash or raw secrets in response schemas.
"""

import re
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class UserRegisterRequest(BaseModel):
    """Input payload for creating a new user account."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()

    @field_validator("full_name")
    @classmethod
    def clean_full_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Full name must contain at least 2 non-space characters.")
        return cleaned

    @field_validator("password")
    @classmethod
    def enforce_password_strength(cls, value: str) -> str:
        if not re.search(r"[A-Z]", value):
            raise ValueError("Password must include at least one uppercase letter.")
        if not re.search(r"[a-z]", value):
            raise ValueError("Password must include at least one lowercase letter.")
        if not re.search(r"\d", value):
            raise ValueError("Password must include at least one digit.")
        if not re.search(r"[^A-Za-z0-9]", value):
            raise ValueError("Password must include at least one special character.")
        return value


class UserLoginRequest(BaseModel):
    """Input payload for authenticating an existing user."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class UserResponse(BaseModel):
    """Public user profile returned by the API (never includes password_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    full_name: str
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    """Response returned after a successful login."""

    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserResponse


class SecretSummaryResponse(BaseModel):
    """Metadata view of a user's stored secret (never exposes ciphertext or plaintext)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    description: str | None
    encryption_version: int
    created_at: datetime
    updated_at: datetime


class SecretCreateRequest(BaseModel):
    """Input payload for storing a new AES-256-GCM encrypted secret."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=500)
    plaintext: str = Field(min_length=1, max_length=10000)

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Title cannot be empty or whitespace only.")
        return cleaned


class SecretDetailResponse(SecretSummaryResponse):
    """Full view returned ONLY to the authorized owner (or valid capability holder)."""

    plaintext: str


class MessageResponse(BaseModel):
    """Generic status confirmation message."""

    message: str


class CapabilityCreateRequest(BaseModel):
    """Input payload for generating a temporary, scoped capability code."""

    model_config = ConfigDict(extra="forbid")

    expires_in_minutes: int = Field(default=15, ge=1, le=10080)  # 1 min to 7 days
    max_uses: int | None = Field(default=None, ge=1, le=100)
    permission: Literal["read"] = "read"


class CapabilityCreateResponse(BaseModel):
    """Returned ONCE when issuing a capability code (raw code is never stored)."""

    id: uuid.UUID
    secret_id: uuid.UUID
    capability_code: str
    permission: str
    expires_at: datetime
    max_uses: int | None
    warning: str = (
        "Copy this capability code now. It is stored only as a SHA-256 hash "
        "and cannot be shown again."
    )


class CapabilitySummaryResponse(BaseModel):
    """Safe metadata view of an issued capability code (no hash or raw code)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    secret_id: uuid.UUID
    permission: str
    expires_at: datetime
    max_uses: int | None
    use_count: int
    revoked: bool
    revoked_at: datetime | None
    created_at: datetime


class CapabilityRedeemRequest(BaseModel):
    """Body-based redemption request (keeps capability code out of URL logs)."""

    model_config = ConfigDict(extra="forbid")

    capability_code: str = Field(min_length=20, max_length=200)


class SharedSecretResponse(BaseModel):
    """Decrypted secret payload returned via a valid capability code."""

    secret_id: uuid.UUID
    title: str
    description: str | None
    plaintext: str
    permission: str
    expires_at: datetime
    remaining_uses: int | None


class AuditLogResponse(BaseModel):
    """Non-sensitive audit event entry visible only to the owning user."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    action: str
    resource_type: str | None
    resource_id: str | None
    outcome: str
    detail: str | None
    ip_address: str | None
    created_at: datetime
