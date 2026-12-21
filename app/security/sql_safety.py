"""
Safe parameterized database query helpers for SQL injection prevention.

Security principles:
- NEVER concatenate, format (f-string), or interpolate user input into SQL strings.
- Always pass user values as bound parameters so PostgreSQL treats them strictly
  as data, never as executable SQL commands.
- Escape LIKE/ILIKE wildcards (%, _, \\) so users cannot abuse wildcard matching.
- Always scope queries to the authenticated owner's UUID to prevent unauthorized reads.
"""

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import SecretRecord


def escape_like_pattern(raw_query: str) -> str:
    """Escape SQL LIKE wildcard characters using backslash as the escape char."""
    return (
        raw_query.replace("\\", "\\\\")
        .replace("%", "\\%")
        .replace("_", "\\_")
    )


def build_safe_search_statement(owner_id: uuid.UUID, raw_query: str, limit: int = 20):
    """
    Build a parameterized SQLAlchemy SELECT statement for searching a user's secrets.

    PostgreSQL receives:
      - SQL template with placeholders (e.g. WHERE owner_id = %(owner_id_1)s AND title ILIKE %(title_1)s)
      - Separate bound parameter values
    So an input like `' OR '1'='1` is searched literally as text inside titles.
    """
    escaped = escape_like_pattern(raw_query.strip())
    like_pattern = f"%{escaped}%"

    return (
        select(SecretRecord)
        .where(
            SecretRecord.owner_id == owner_id,
            SecretRecord.title.ilike(like_pattern, escape="\\"),
        )
        .order_by(SecretRecord.created_at.desc())
        .limit(limit)
    )


def search_user_secrets_safe(
    db: Session,
    *,
    owner_id: uuid.UUID,
    raw_query: str,
    limit: int = 20,
) -> list[SecretRecord]:
    """Execute the parameterized secret-title search query safely."""
    stmt = build_safe_search_statement(owner_id, raw_query, limit=limit)
    return list(db.scalars(stmt).all())


def list_user_secrets_safe(
    db: Session,
    *,
    owner_id: uuid.UUID,
    limit: int = 50,
) -> list[SecretRecord]:
    """List metadata for secrets owned strictly by the given user UUID."""
    stmt = (
        select(SecretRecord)
        .where(SecretRecord.owner_id == owner_id)
        .order_by(SecretRecord.created_at.desc())
        .limit(limit)
    )
    return list(db.scalars(stmt).all())
