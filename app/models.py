"""
SQLAlchemy ORM models defining our PostgreSQL database schema.

Tables:
1. users         - Registered user accounts (Argon2id password hashes only)
2. secrets       - User-owned records encrypted with AES-256-GCM
3. capabilities  - Temporary, scoped, revocable capability tokens (hashed)
4. audit_logs    - Security event trail (never stores sensitive plaintext)
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utc_now() -> datetime:
    """Return the current UTC timestamp (timezone-aware)."""
    return datetime.now(timezone.utc)


class User(Base):
    """Stores authenticated user accounts."""

    __tablename__ = "users"

    # UUID primary key prevents attackers from guessing sequential IDs (1, 2, 3...)
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)

    # Stores Argon2id hash string — NEVER a plain-text password
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    secrets: Mapped[list["SecretRecord"]] = relationship(
        back_populates="owner", cascade="all, delete-orphan"
    )


class SecretRecord(Base):
    """Stores sensitive payloads encrypted at rest using AES-256-GCM."""

    __tablename__ = "secrets"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )

    # Metadata kept searchable via parameterized queries (do not put secrets in title!)
    title: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)

    # AES-256-GCM outputs: Base64(ciphertext + 16-byte auth tag) and unique 12-byte nonce
    ciphertext_b64: Mapped[str] = mapped_column(Text, nullable=False)
    nonce_b64: Mapped[str] = mapped_column(String(64), nullable=False)

    # Supports future encryption key rotation or algorithm upgrades
    encryption_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )

    owner: Mapped["User"] = relationship(back_populates="secrets")
    capabilities: Mapped[list["CapabilityToken"]] = relationship(
        back_populates="secret", cascade="all, delete-orphan"
    )


class CapabilityToken(Base):
    """Stores expiring, revocable capability codes for temporary scoped sharing."""

    __tablename__ = "capabilities"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    secret_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("secrets.id", ondelete="CASCADE"), index=True, nullable=False
    )
    created_by: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )

    # SHA-256 hex digest of the random capability code — raw token is NEVER stored
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)

    # Least-privilege scope (currently "read")
    permission: Mapped[str] = mapped_column(String(20), default="read", nullable=False)

    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    max_uses: Mapped[int | None] = mapped_column(Integer, nullable=True)
    use_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    secret: Mapped["SecretRecord"] = relationship(back_populates="capabilities")


class AuditLog(Base):
    """Records security-relevant actions without ever logging secrets or passwords."""

    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )

    action: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_type: Mapped[str | None] = mapped_column(String(40), nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[str] = mapped_column(String(20), nullable=False)  # success | denied | error
    detail: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
