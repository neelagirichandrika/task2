"""
JWT access token creation, validation, and FastAPI authentication dependency.

Security principles:
- Signing secret loaded from environment variables (never hardcoded).
- Explicit allowed algorithm list prevents algorithm-confusion attacks ("alg: none").
- Short-lived access tokens limit damage if a token is ever intercepted.
- Tokens carry only non-sensitive identity metadata (user UUID, timestamps, jti).
"""

import uuid
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import User

settings = get_settings()
_bearer_scheme = HTTPBearer(auto_error=True)

_MIN_SECRET_LENGTH = 32


def _get_jwt_secret() -> str:
    """Validate and return the configured JWT signing secret."""
    secret = settings.jwt_secret_key
    if not secret or "CHANGE_ME" in secret or len(secret) < _MIN_SECRET_LENGTH:
        raise RuntimeError(
            "JWT_SECRET_KEY is missing, weak, or still set to a placeholder. "
            "Configure a strong random secret (>= 32 characters) in .env."
        )
    return secret


def create_access_token(user_id: uuid.UUID) -> str:
    """Create a signed, short-lived JWT access token for an authenticated user."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.jwt_expire_minutes)
    payload = {
        "sub": str(user_id),
        "type": "access",
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": expires_at,
    }
    return jwt.encode(payload, _get_jwt_secret(), algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> uuid.UUID:
    """Decode and strictly validate a JWT access token, returning the user UUID."""
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired authentication token.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(
            token,
            _get_jwt_secret(),
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp", "iat", "type"]},
        )
    except jwt.PyJWTError as exc:
        raise credentials_error from exc

    if payload.get("type") != "access":
        raise credentials_error

    try:
        return uuid.UUID(str(payload["sub"]))
    except (ValueError, TypeError) as exc:
        raise credentials_error from exc


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(_bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """FastAPI dependency returning the authenticated, active user."""
    user_id = decode_access_token(credentials.credentials)

    # Parameterized SQLAlchemy query prevents SQL injection
    user = db.scalar(select(User).where(User.id == user_id))
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user
