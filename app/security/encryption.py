"""
AES-256-GCM authenticated encryption and decryption utilities.

Security principles:
- AES-256 uses a 256-bit (32-byte) secret key loaded strictly from environment variables.
- GCM (Galois/Counter Mode) provides BOTH confidentiality AND integrity (AEAD):
  it attaches a 128-bit authentication tag that detects any tampering.
- A fresh random 96-bit (12-byte) nonce is generated for every encryption operation.
  NEVER reuse a nonce with the same AES-GCM key.
- Associated Authenticated Data (AAD) cryptographically binds each ciphertext to its
  owner_id and secret_id, so moving ciphertext between rows fails decryption.
"""

import base64
import binascii
import os
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import get_settings

KEY_LENGTH_BYTES = 32   # 256 bits
NONCE_LENGTH_BYTES = 12 # 96 bits (recommended standard for AES-GCM)
CURRENT_ENCRYPTION_VERSION = 1


class EncryptionError(Exception):
    """Raised when encryption key config is invalid or decryption/auth fails."""


def _load_master_key() -> bytes:
    """Decode and strictly validate the Base64-encoded 256-bit master key."""
    raw_b64 = get_settings().aes_master_key
    if not raw_b64 or "CHANGE_ME" in raw_b64:
        raise EncryptionError(
            "AES_MASTER_KEY is missing or still set to a placeholder in .env."
        )
    try:
        key = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EncryptionError("AES_MASTER_KEY is not valid Base64.") from exc

    if len(key) != KEY_LENGTH_BYTES:
        raise EncryptionError(
            f"AES_MASTER_KEY must decode to exactly {KEY_LENGTH_BYTES} bytes (256 bits)."
        )
    return key


def build_secret_aad(owner_id: uuid.UUID, secret_id: uuid.UUID) -> bytes:
    """
    Build deterministic Associated Authenticated Data (AAD).
    AAD is NOT encrypted, but GCM authenticates it alongside the ciphertext.
    """
    return f"securevault:v{CURRENT_ENCRYPTION_VERSION}:owner={owner_id}:secret={secret_id}".encode(
        "utf-8"
    )


def encrypt_secret(plaintext: str, *, aad: bytes) -> tuple[str, str]:
    """
    Encrypt UTF-8 plaintext using AES-256-GCM.

    Returns:
        (ciphertext_b64, nonce_b64)
        Note: cryptography's AESGCM automatically appends the 16-byte GCM
        authentication tag to the ciphertext bytes.
    """
    key = _load_master_key()
    nonce = os.urandom(NONCE_LENGTH_BYTES)
    aesgcm = AESGCM(key)
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad)

    return (
        base64.b64encode(ciphertext_with_tag).decode("ascii"),
        base64.b64encode(nonce).decode("ascii"),
    )


def decrypt_secret(ciphertext_b64: str, nonce_b64: str, *, aad: bytes) -> str:
    """
    Decrypt and authenticate Base64-encoded AES-256-GCM ciphertext.

    Raises EncryptionError if the ciphertext, tag, nonce, key, or AAD was altered.
    """
    key = _load_master_key()
    try:
        ciphertext_with_tag = base64.b64decode(ciphertext_b64, validate=True)
        nonce = base64.b64decode(nonce_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EncryptionError("Stored encrypted data is corrupted.") from exc

    if len(nonce) != NONCE_LENGTH_BYTES:
        raise EncryptionError("Stored encryption nonce has an invalid length.")

    aesgcm = AESGCM(key)
    try:
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext_with_tag, aad)
    except InvalidTag as exc:
        raise EncryptionError(
            "Decryption failed: authentication tag mismatch (data or context may have been tampered with)."
        ) from exc

    return plaintext_bytes.decode("utf-8")
