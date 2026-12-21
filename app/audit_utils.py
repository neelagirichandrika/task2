"""
Reusable security audit logging helper.

Security principle:
Record who did what and when, while NEVER storing passwords, encryption keys,
raw capability codes, JWT tokens, or decrypted secret contents.
"""

import uuid

from fastapi import Request
from sqlalchemy.orm import Session

from app.models import AuditLog


def record_audit_event(
    db: Session,
    *,
    action: str,
    outcome: str,
    user_id: uuid.UUID | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    detail: str | None = None,
    request: Request | None = None,
) -> None:
    """Insert a non-sensitive security audit log row and commit it."""
    client_ip = request.client.host if request and request.client else None
    entry = AuditLog(
        user_id=user_id,
        action=action,
        outcome=outcome,
        resource_type=resource_type,
        resource_id=resource_id,
        detail=detail[:255] if detail else None,
        ip_address=client_ip,
    )
    db.add(entry)
    db.commit()
