"""
Capability-code sharing, listing, redemption, and revocation routes (Phase 7).

Security highlights:
- Only the secret owner can issue, list, or revoke capability codes.
- Raw capability codes are returned ONCE and stored strictly as SHA-256 hashes.
- Atomic conditional UPDATE prevents race conditions on one-time/limited-use codes.
- Generic 403 error message on failed redemption prevents token enumeration.
- Supports both POST /shared/redeem (preferred: keeps code out of URL logs)
  and GET /shared/{capability_code}.
"""

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Path, Request, status
from sqlalchemy import and_, or_, select, update
from sqlalchemy.orm import Session

from app.audit_utils import record_audit_event
from app.database import get_db
from app.models import CapabilityToken, SecretRecord, User
from app.schemas import (
    CapabilityCreateRequest,
    CapabilityCreateResponse,
    CapabilityRedeemRequest,
    CapabilitySummaryResponse,
    MessageResponse,
    SharedSecretResponse,
)
from app.security.auth import get_current_user
from app.security.capabilities import (
    generate_capability_code,
    hash_capability_code,
    validate_capability_record,
    verify_capability_hash,
)
from app.security.encryption import EncryptionError, build_secret_aad, decrypt_secret

router = APIRouter(tags=["Capability Sharing"])

_INVALID_CAPABILITY_MSG = "Capability code is invalid, expired, revoked, or exhausted."


def _redeem_capability(
    raw_code: str,
    request: Request,
    db: Session,
) -> SharedSecretResponse:
    """Shared validation, atomic consumption, and decryption logic for redeeming a code."""
    token_hash = hash_capability_code(raw_code.strip())
    capability = db.scalar(
        select(CapabilityToken).where(CapabilityToken.token_hash == token_hash)
    )

    if capability is None or not verify_capability_hash(raw_code.strip(), capability.token_hash):
        record_audit_event(
            db,
            action="CAPABILITY_DENIED",
            outcome="denied",
            resource_type="capability",
            detail="Presented unknown capability code.",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=_INVALID_CAPABILITY_MSG,
        )

    now = datetime.now(timezone.utc)
    is_valid, reason = validate_capability_record(capability, now=now)
    if not is_valid:
        record_audit_event(
            db,
            action="CAPABILITY_DENIED",
            outcome="denied",
            resource_type="capability",
            resource_id=str(capability.id),
            detail=f"Capability redemption rejected ({reason}).",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=_INVALID_CAPABILITY_MSG,
        )

    # Atomic conditional UPDATE prevents race conditions when max_uses is set
    stmt = (
        update(CapabilityToken)
        .where(
            CapabilityToken.id == capability.id,
            CapabilityToken.revoked.is_(False),
            CapabilityToken.expires_at > now,
            or_(
                CapabilityToken.max_uses.is_(None),
                CapabilityToken.use_count < CapabilityToken.max_uses,
            ),
        )
        .values(use_count=CapabilityToken.use_count + 1)
        .returning(CapabilityToken.use_count)
    )
    new_use_count = db.execute(
        stmt, execution_options={"synchronize_session": False}
    ).scalar_one_or_none()
    if new_use_count is None:
        db.rollback()
        record_audit_event(
            db,
            action="CAPABILITY_DENIED",
            outcome="denied",
            resource_type="capability",
            resource_id=str(capability.id),
            detail="Capability became invalid or exhausted concurrently.",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=_INVALID_CAPABILITY_MSG,
        )
    db.commit()

    secret = db.scalar(
        select(SecretRecord).where(
            and_(SecretRecord.id == capability.secret_id)
        )
    )
    if secret is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Secret not found.",
        )

    aad = build_secret_aad(secret.owner_id, secret.id)
    try:
        plaintext = decrypt_secret(secret.ciphertext_b64, secret.nonce_b64, aad=aad)
    except EncryptionError as exc:
        record_audit_event(
            db,
            action="CAPABILITY_DECRYPT_FAILED",
            outcome="error",
            resource_type="secret",
            resource_id=str(secret.id),
            detail="AES-256-GCM integrity verification failed during shared access.",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Stored secret failed integrity verification and cannot be decrypted.",
        ) from exc

    record_audit_event(
        db,
        action="CAPABILITY_REDEEMED",
        outcome="success",
        resource_type="capability",
        resource_id=str(capability.id),
        detail=f"Shared secret accessed (use_count={new_use_count}).",
        request=request,
    )

    remaining_uses = (
        None if capability.max_uses is None else max(capability.max_uses - new_use_count, 0)
    )
    return SharedSecretResponse(
        secret_id=secret.id,
        title=secret.title,
        description=secret.description,
        plaintext=plaintext,
        permission=capability.permission,
        expires_at=capability.expires_at,
        remaining_uses=remaining_uses,
    )


@router.post(
    "/secrets/{secret_id}/share",
    response_model=CapabilityCreateResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate an expiring capability code to share one secret",
)
def create_capability(
    secret_id: uuid.UUID,
    payload: CapabilityCreateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> CapabilityCreateResponse:
    """Issue a temporary, read-only capability code for a secret owned by the user."""
    secret = db.scalar(select(SecretRecord).where(SecretRecord.id == secret_id))
    if secret is None or secret.owner_id != current_user.id:
        record_audit_event(
            db,
            action="CAPABILITY_CREATE_DENIED",
            outcome="denied",
            user_id=current_user.id,
            resource_type="secret",
            resource_id=str(secret_id),
            detail="Attempted to share nonexistent or unauthorized secret.",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Secret not found.",
        )

    raw_code, token_hash = generate_capability_code()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=payload.expires_in_minutes)

    capability = CapabilityToken(
        secret_id=secret.id,
        created_by=current_user.id,
        token_hash=token_hash,
        permission=payload.permission,
        expires_at=expires_at,
        max_uses=payload.max_uses,
    )
    db.add(capability)
    db.commit()
    db.refresh(capability)

    record_audit_event(
        db,
        action="CAPABILITY_CREATED",
        outcome="success",
        user_id=current_user.id,
        resource_type="capability",
        resource_id=str(capability.id),
        detail=(
            f"Issued capability for secret {secret.id} "
            f"(ttl_min={payload.expires_in_minutes}, max_uses={payload.max_uses})."
        ),
        request=request,
    )
    return CapabilityCreateResponse(
        id=capability.id,
        secret_id=capability.secret_id,
        capability_code=raw_code,
        permission=capability.permission,
        expires_at=capability.expires_at,
        max_uses=capability.max_uses,
    )


@router.get(
    "/secrets/{secret_id}/capabilities",
    response_model=list[CapabilitySummaryResponse],
    summary="List capability codes issued for one of your secrets",
)
def list_secret_capabilities(
    secret_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[CapabilityToken]:
    """Return metadata for capability codes belonging to the owner's secret."""
    secret = db.scalar(select(SecretRecord).where(SecretRecord.id == secret_id))
    if secret is None or secret.owner_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Secret not found.",
        )

    stmt = (
        select(CapabilityToken)
        .where(CapabilityToken.secret_id == secret.id)
        .order_by(CapabilityToken.created_at.desc())
    )
    return list(db.scalars(stmt).all())


@router.post(
    "/capabilities/{capability_id}/revoke",
    response_model=MessageResponse,
    summary="Immediately revoke a capability code",
)
def revoke_capability(
    capability_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Revoke a capability code owned by the authenticated user."""
    capability = db.scalar(
        select(CapabilityToken).where(CapabilityToken.id == capability_id)
    )
    if capability is None or capability.created_by != current_user.id:
        record_audit_event(
            db,
            action="CAPABILITY_REVOKE_DENIED",
            outcome="denied",
            user_id=current_user.id,
            resource_type="capability",
            resource_id=str(capability_id),
            detail="Attempted to revoke nonexistent or unauthorized capability.",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Capability code not found.",
        )

    if not capability.revoked:
        capability.revoked = True
        capability.revoked_at = datetime.now(timezone.utc)
        db.commit()

    record_audit_event(
        db,
        action="CAPABILITY_REVOKED",
        outcome="success",
        user_id=current_user.id,
        resource_type="capability",
        resource_id=str(capability.id),
        detail="Capability code revoked by owner.",
        request=request,
    )
    return MessageResponse(message="Capability code revoked successfully.")


@router.post(
    "/shared/redeem",
    response_model=SharedSecretResponse,
    summary="Redeem a capability code via request body (recommended)",
)
def redeem_capability_post(
    payload: CapabilityRedeemRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> SharedSecretResponse:
    """Preferred redemption method because the token is NOT placed in the URL."""
    return _redeem_capability(payload.capability_code, request, db)


@router.get(
    "/shared/{capability_code}",
    response_model=SharedSecretResponse,
    summary="Redeem a capability code via URL path",
)
def redeem_capability_get(
    request: Request,
    capability_code: str = Path(..., min_length=20, max_length=200),
    db: Session = Depends(get_db),
) -> SharedSecretResponse:
    """Convenience GET endpoint to redeem a capability code directly."""
    return _redeem_capability(capability_code, request, db)
