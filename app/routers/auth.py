"""
Authentication routes: registration, login, and authenticated profile lookup.
"""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit_utils import record_audit_event
from app.config import get_settings
from app.database import get_db
from app.models import User
from app.schemas import TokenResponse, UserLoginRequest, UserRegisterRequest, UserResponse
from app.security.auth import create_access_token, get_current_user
from app.security.password import (
    hash_password,
    needs_rehash,
    verify_dummy_password,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])
settings = get_settings()


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
def register_user(
    payload: UserRegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    """Create a user with an Argon2id-hashed password."""
    existing = db.scalar(select(User).where(User.email == payload.email))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = User(
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        ) from exc

    db.refresh(user)
    record_audit_event(
        db,
        action="USER_REGISTERED",
        outcome="success",
        user_id=user.id,
        resource_type="user",
        resource_id=str(user.id),
        detail="New user account created.",
        request=request,
    )
    return user


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate and receive a JWT access token",
)
def login_user(
    payload: UserLoginRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Verify credentials using Argon2id and return a short-lived Bearer token."""
    user = db.scalar(select(User).where(User.email == payload.email))

    if user is None:
        # Equalize response timing to make email enumeration harder
        verify_dummy_password(payload.password)
        record_audit_event(
            db,
            action="LOGIN_FAILED",
            outcome="denied",
            resource_type="user",
            detail="Invalid login attempt.",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active or not verify_password(payload.password, user.password_hash):
        record_audit_event(
            db,
            action="LOGIN_FAILED",
            outcome="denied",
            user_id=user.id,
            resource_type="user",
            resource_id=str(user.id),
            detail="Invalid credentials or inactive account.",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Upgrade legacy password hashes seamlessly if Argon2id parameters change
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)
        db.commit()
        db.refresh(user)

    access_token = create_access_token(user.id)
    record_audit_event(
        db,
        action="LOGIN_SUCCESS",
        outcome="success",
        user_id=user.id,
        resource_type="user",
        resource_id=str(user.id),
        detail="User authenticated and access token issued.",
        request=request,
    )
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in_minutes=settings.jwt_expire_minutes,
        user=UserResponse.model_validate(user),
    )


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get the currently authenticated user's profile",
)
def get_me(current_user: User = Depends(get_current_user)) -> User:
    """Return profile info for the user identified by the Bearer JWT."""
    return current_user
