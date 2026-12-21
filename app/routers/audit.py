"""
Security audit log routes (Phase 8).

Allows authenticated users to inspect ONLY their own security event history
(logins, secret reads/writes, sharing, and denied unauthorized access attempts).
"""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, User
from app.schemas import AuditLogResponse
from app.security.auth import get_current_user

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])


@router.get(
    "",
    response_model=list[AuditLogResponse],
    summary="View the authenticated user's own security audit log",
)
def list_my_audit_logs(
    limit: int = Query(default=50, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AuditLog]:
    """Return newest security events scoped strictly to current_user.id."""
    stmt = (
        select(AuditLog)
        .where(AuditLog.user_id == current_user.id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
    )
    return list(db.scalars(stmt).all())
