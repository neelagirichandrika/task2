"""
Argon2id password hashing and verification utilities.

Security principles:
- NEVER store plain-text passwords or use fast hashes like MD5/SHA-256.
- Argon2id is the modern winner of the Password Hashing Competition and resists
  both GPU brute-force attacks (memory-hard) and side-channel attacks.
- Random per-password salt is generated and stored automatically inside the hash string.
"""

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# OWASP-aligned Argon2id parameters:
# - memory_cost: 65536 KiB (64 MiB per hash attempt)
# - time_cost: 3 iterations
# - parallelism: 4 lanes
_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Pre-computed dummy hash used when a login email does not exist,
# so responses take roughly the same time and reduce user-enumeration timing leaks.
_DUMMY_HASH = _hasher.hash("dummy-password-for-timing-equalization-only!")


def hash_password(plain_password: str) -> str:
    """Hash a plain-text password using Argon2id."""
    return _hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plain-text password against an Argon2id hash safely."""
    try:
        return _hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def verify_dummy_password(plain_password: str) -> None:
    """Perform a dummy Argon2id check when a user email is not found."""
    verify_password(plain_password, _DUMMY_HASH)


def needs_rehash(password_hash: str) -> bool:
    """Check whether an existing hash should be upgraded to current parameters."""
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return False
