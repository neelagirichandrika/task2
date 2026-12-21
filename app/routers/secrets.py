"""
Secrets routes: encrypted CRUD + safe parameterized search (Phase 6).

Notice route order: "/search" is registered BEFORE "/{secret_id}" so FastAPI
never tries to parse the literal word "search" as a UUID.
"""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit_utils import record_audit_event
from app.database import get_db
from app.models import SecretRecord, User
from app.schemas import (
    MessageResponse,
    SecretCreateRequest,
    SecretDetailResponse,
    SecretSummaryResponse,
)
from app.security.auth import get_current_user
from app.security.encryption import (
    CURRENT_ENCRYPTION_VERSION,
    EncryptionError,
    build_secret_aad,
    decrypt_secret,
    encrypt_secret,
)
from app.security.sql_safety import list_user_secrets_safe, search_user_secrets_safe

router = APIRouter(prefix="/secrets", tags=["Secrets"])


@router.post(
    "",
    response_model=SecretSummaryResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Encrypt and store a new secret using AES-256-GCM",
)
def create_secret(
    payload: SecretCreateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SecretRecord:
    """Encrypt plaintext before saving to PostgreSQL; never store or log plaintext."""
    secret_id = uuid.uuid4()
    aad = build_secret_aad(current_user.id, secret_id)
    try:
        ciphertext_b64, nonce_b64 = encrypt_secret(payload.plaintext, aad=aad)
    except EncryptionError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Encryption service configuration error.",
        ) from exc

    record = SecretRecord(
        id=secret_id,
        owner_id=current_user.id,
        title=payload.title,
        description=payload.description.strip() if payload.description else None,
        ciphertext_b64=ciphertext_b64,
        nonce_b64=nonce_b64,
        encryption_version=CURRENT_ENCRYPTION_VERSION,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    record_audit_event(
        db,
        action="SECRET_CREATED",
        outcome="success",
        user_id=current_user.id,
        resource_type="secret",
        resource_id=str(record.id),
        detail="Encrypted secret stored using AES-256-GCM.",
        request=request,
    )
    return record


@router.get(
    "",
    response_model=list[SecretSummaryResponse],
    summary="List metadata for the authenticated user's own secrets",
)
def list_secrets(
    limit: int = Query(default=50, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[SecretRecord]:
    """Return only metadata belonging to the authenticated user."""
    return list_user_secrets_safe(db, owner_id=current_user.id, limit=limit)


@router.get(
    "/search",
    response_model=list[SecretSummaryResponse],
    summary="Safely search secret titles using parameterized SQL queries",
)
def search_secrets(
    request: Request,
    q: str = Query(
        ...,
        min_length=1,
        max_length=100,
        description="Text to match in your secret titles (SQL injection payloads are treated as plain text).",
    ),
    limit: int = Query(default=20, ge=1, le=50),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[SecretRecord]:
    """Parameterized search scoped strictly to the authenticated user."""
    results = search_user_secrets_safe(
        db,
        owner_id=current_user.id,
        raw_query=q,
        limit=limit,
    )
    record_audit_event(
        db,
        action="SECRET_SEARCHED",
        outcome="success",
        user_id=current_user.id,
        resource_type="secret",
        detail=f"Parameterized title search executed (matches={len(results)}).",
        request=request,
    )
    return results


@router.get(
    "/{secret_id}",
    response_model=SecretDetailResponse,
    summary="Decrypt and read a secret owned by the authenticated user",
)
def read_secret(
    secret_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SecretDetailResponse:
    """Enforce strict ownership check and decrypt using authenticated AES-256-GCM."""
    record = db.scalar(select(SecretRecord).where(SecretRecord.id == secret_id))

    # Return 404 for both missing records and other users' records
    # so attackers cannot probe which UUIDs exist.
    if record is None or record.owner_id != current_user.id:
        record_audit_event(
            db,
            action="SECRET_ACCESS_DENIED",
            outcome="denied",
            user_id=current_user.id,
            resource_type="secret",
            resource_id=str(secret_id),
            detail="Attempted to read nonexistent or unauthorized secret.",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Secret not found.",
        )

    aad = build_secret_aad(record.owner_id, record.id)
    try:
        plaintext = decrypt_secret(record.ciphertext_b64, record.nonce_b64, aad=aad)
    except EncryptionError as exc:
        record_audit_event(
            db,
            action="SECRET_DECRYPT_FAILED",
            outcome="error",
            user_id=current_user.id,
            resource_type="secret",
            resource_id=str(record.id),
            detail="AES-256-GCM integrity verification failed.",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Stored secret failed integrity verification and cannot be decrypted.",
        ) from exc

    record_audit_event(
        db,
        action="SECRET_READ",
        outcome="success",
        user_id=current_user.id,
        resource_type="secret",
        resource_id=str(record.id),
        detail="Owner decrypted and read secret.",
        request=request,
    )
    return SecretDetailResponse(
        id=record.id,
        title=record.title,
        description=record.description,
        encryption_version=record.encryption_version,
        created_at=record.created_at,
        updated_at=record.updated_at,
        plaintext=plaintext,
    )


@router.delete(
    "/{secret_id}",
    response_model=MessageResponse,
    summary="Delete a secret owned by the authenticated user",
)
def delete_secret(
    secret_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Delete a user's own secret and cascade-delete its capability tokens."""
    record = db.scalar(select(SecretRecord).where(SecretRecord.id == secret_id))
    if record is None or record.owner_id != current_user.id:
        record_audit_event(
            db,
            action="SECRET_DELETE_DENIED",
            outcome="denied",
            user_id=current_user.id,
            resource_type="secret",
            resource_id=str(secret_id),
            detail="Attempted to delete nonexistent or unauthorized secret.",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Secret not found.",
        )

    db.delete(record)
    db.commit()
    record_audit_event(
        db,
        action="SECRET_DELETED",
        outcome="success",
        user_id=current_user.id,
        resource_type="secret",
        resource_id=str(secret_id),
        detail="Owner deleted secret and associated capability tokens.",
        request=request,
    )
    return MessageResponse(message="Secret deleted successfully.")
