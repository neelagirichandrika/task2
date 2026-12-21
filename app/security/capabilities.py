"""
Capability-code authorization utilities.

Security principles:
- Capability tokens are generated using a CSPRNG (secrets.token_urlsafe(32))
  yielding 256 bits of entropy — completely unguessable.
- Only the SHA-256 digest of the capability code is stored in PostgreSQL,
  so a database leak never exposes active sharing tokens.
- Constant-time comparison (hmac.compare_digest) avoids timing leaks.
- Every capability code enforces least-privilege scope, expiration, optional
  max_uses, and immediate revocation.
"""

import hashlib
import hmac
import secrets
from datetime import datetime, timezone

from app.models import CapabilityToken

CAPABILITY_BYTES = 32  # 256 bits of cryptographic entropy


def generate_capability_code() -> tuple[str, str]:
    """
    Generate a new unguessable capability code and its SHA-256 hex hash.

    Returns:
        (raw_code, token_hash)
        Show raw_code ONCE to the owner; store ONLY token_hash in the database.
    """
    raw_code = secrets.token_urlsafe(CAPABILITY_BYTES)
    return raw_code, hash_capability_code(raw_code)


def hash_capability_code(raw_code: str) -> str:
    """Return the lowercase SHA-256 hex digest of a capability code."""
    return hashlib.sha256(raw_code.encode("utf-8")).hexdigest()


def verify_capability_hash(raw_code: str, expected_hash: str) -> bool:
    """Compare the hash of a presented capability code in constant time."""
    computed = hash_capability_code(raw_code)
    return hmac.compare_digest(computed, expected_hash)


def _as_utc(dt: datetime) -> datetime:
    """Ensure a datetime is timezone-aware UTC (handles SQLite naive values cleanly)."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def validate_capability_record(
    capability: CapabilityToken,
    *,
    now: datetime | None = None,
) -> tuple[bool, str]:
    """
    Validate whether a capability record may currently be redeemed.

    Returns:
        (is_valid, reason_code)
    """
    current_time = _as_utc(now or datetime.now(timezone.utc))
    if capability.revoked:
        return False, "revoked"
    if _as_utc(capability.expires_at) <= current_time:
        return False, "expired"
    if capability.max_uses is not None and capability.use_count >= capability.max_uses:
        return False, "max_uses_exceeded"
    return True, "valid"
