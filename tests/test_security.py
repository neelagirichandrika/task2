"""
Comprehensive automated security test suite for SecureVault API (Phase 9).

Covers:
1. Authentication & Argon2id password security
2. JWT tampering, expiration, and algorithm-confusion attacks
3. SQL injection attempts & wildcard escaping
4. AES-256-GCM confidentiality, unique nonces, tamper detection, and AAD binding
5. Unauthorized cross-user access (IDOR / BOLA)
6. Capability-code hashing, expiration, revocation, and max_uses enforcement
7. Hardened headers, log redaction, audit log safety, and rate limiting
"""

import base64
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings, validate_security_config
from app.models import AuditLog, CapabilityToken, SecretRecord, User
from app.security.middleware import _sanitize_path_for_logs, rate_limiter
from tests.conftest import auth_headers, register_and_login


# ---------------------------------------------------------------------------
# 1. Authentication & Password Security Tests
# ---------------------------------------------------------------------------


def test_register_hashes_password_with_argon2id(
    client: TestClient, db_session: Session
) -> None:
    password = "StrongPassword!99"
    res = client.post(
        "/auth/register",
        json={"email": "Alice@Example.com", "full_name": "Alice", "password": password},
    )
    assert res.status_code == 201
    body = res.json()
    assert body["email"] == "alice@example.com"  # Normalized to lowercase
    assert "password_hash" not in body
    assert "password" not in body

    user = db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user is not None
    assert user.password_hash != password
    assert user.password_hash.startswith("$argon2id$")


def test_weak_password_and_mass_assignment_rejected(client: TestClient) -> None:
    weak = client.post(
        "/auth/register",
        json={"email": "weak@example.com", "full_name": "Weak", "password": "123"},
    )
    assert weak.status_code == 422

    # Unexpected field must be rejected by ConfigDict(extra="forbid")
    extra_field = client.post(
        "/auth/register",
        json={
            "email": "extra@example.com",
            "full_name": "Extra",
            "password": "StrongPassword!99",
            "is_active": False,
        },
    )
    assert extra_field.status_code == 422


def test_duplicate_email_and_generic_login_failure(client: TestClient) -> None:
    register_and_login(client, email="alice@example.com", full_name="Alice")
    dup = client.post(
        "/auth/register",
        json={"email": "alice@example.com", "full_name": "Alice2", "password": "StrongPassword!99"},
    )
    assert dup.status_code == 409

    wrong_pw = client.post(
        "/auth/login",
        json={"email": "alice@example.com", "password": "WrongPassword!99"},
    )
    unknown_email = client.post(
        "/auth/login",
        json={"email": "nobody@example.com", "password": "StrongPassword!99"},
    )
    assert wrong_pw.status_code == 401
    assert unknown_email.status_code == 401
    assert wrong_pw.json()["detail"] == unknown_email.json()["detail"]


def test_jwt_tampering_expiration_and_alg_none_rejected(client: TestClient) -> None:
    user, token = register_and_login(client, email="alice@example.com", full_name="Alice")

    # Missing token
    assert client.get("/auth/me").status_code in (401, 403)

    # Tampered signature
    tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
    assert client.get("/auth/me", headers=auth_headers(tampered)).status_code == 401

    # Expired token
    settings = get_settings()
    now = datetime.now(timezone.utc)
    expired = jwt.encode(
        {
            "sub": user["id"],
            "type": "access",
            "jti": str(uuid.uuid4()),
            "iat": now - timedelta(hours=2),
            "exp": now - timedelta(hours=1),
        },
        settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )
    assert client.get("/auth/me", headers=auth_headers(expired)).status_code == 401

    # Unsigned "alg: none" attack token
    alg_none = jwt.encode(
        {"sub": user["id"], "type": "access", "iat": now, "exp": now + timedelta(minutes=10)},
        "",
        algorithm="none",
    )
    assert client.get("/auth/me", headers=auth_headers(alg_none)).status_code == 401


# ---------------------------------------------------------------------------
# 2. SQL Injection Prevention Tests
# ---------------------------------------------------------------------------


def test_sql_injection_payloads_blocked_and_data_preserved(
    client: TestClient, db_session: Session
) -> None:
    _, alice_token = register_and_login(client, email="alice@example.com", full_name="Alice")
    _, bob_token = register_and_login(client, email="bob@example.com", full_name="Bob")

    client.post(
        "/secrets",
        headers=auth_headers(alice_token),
        json={"title": "Alice Cloud Keys", "plaintext": "ALICE_SECRET"},
    )
    client.post(
        "/secrets",
        headers=auth_headers(bob_token),
        json={"title": "Bob Payroll Data", "plaintext": "BOB_SECRET"},
    )

    payloads = [
        "' OR '1'='1",
        "' OR 1=1 --",
        "'; DROP TABLE secrets; --",
        "' UNION SELECT id, email, password_hash, '', '', '', 1, created_at, created_at FROM users --",
        "%%%%",
        "____",
    ]
    for payload in payloads:
        res = client.get(
            "/secrets/search",
            headers=auth_headers(alice_token),
            params={"q": payload},
        )
        assert res.status_code == 200, f"Unexpected status for payload {payload!r}"
        assert res.json() == [], f"Payload leaked data: {payload!r}"

    # Legitimate search returns ONLY Alice's record, never Bob's
    good = client.get(
        "/secrets/search",
        headers=auth_headers(alice_token),
        params={"q": "Cloud"},
    )
    assert good.status_code == 200
    assert [row["title"] for row in good.json()] == ["Alice Cloud Keys"]

    # Confirm table and rows were NOT dropped
    total_rows = len(list(db_session.scalars(select(SecretRecord)).all()))
    assert total_rows == 2


def test_sql_injection_in_login_email_rejected(client: TestClient) -> None:
    res = client.post(
        "/auth/login",
        json={"email": "admin@example.com' OR '1'='1", "password": "anything"},
    )
    assert res.status_code == 422


# ---------------------------------------------------------------------------
# 3. AES-256-GCM Encryption & Integrity Tests
# ---------------------------------------------------------------------------


def test_aes_encryption_at_rest_unique_nonces_and_tamper_detection(
    client: TestClient, db_session: Session
) -> None:
    _, token = register_and_login(client, email="alice@example.com", full_name="Alice")
    plaintext = "ULTRA_SENSITIVE_API_SECRET_42"

    r1 = client.post(
        "/secrets",
        headers=auth_headers(token),
        json={"title": "Key 1", "plaintext": plaintext},
    )
    r2 = client.post(
        "/secrets",
        headers=auth_headers(token),
        json={"title": "Key 2", "plaintext": plaintext},
    )
    assert r1.status_code == 201 and r2.status_code == 201
    id1, id2 = uuid.UUID(r1.json()["id"]), uuid.UUID(r2.json()["id"])

    rec1 = db_session.scalar(select(SecretRecord).where(SecretRecord.id == id1))
    rec2 = db_session.scalar(select(SecretRecord).where(SecretRecord.id == id2))
    assert rec1 is not None and rec2 is not None

    # Plaintext never stored at rest, and nonces/ciphertexts are unique
    assert plaintext not in rec1.ciphertext_b64
    assert rec1.nonce_b64 != rec2.nonce_b64
    assert rec1.ciphertext_b64 != rec2.ciphertext_b64

    # Owner can decrypt cleanly
    read_ok = client.get(f"/secrets/{id1}", headers=auth_headers(token))
    assert read_ok.status_code == 200
    assert read_ok.json()["plaintext"] == plaintext

    # Flip 1 bit in stored ciphertext -> GCM auth tag MUST reject decryption
    raw = bytearray(base64.b64decode(rec1.ciphertext_b64))
    raw[0] ^= 0x01
    rec1.ciphertext_b64 = base64.b64encode(bytes(raw)).decode("ascii")
    db_session.commit()

    read_tampered = client.get(f"/secrets/{id1}", headers=auth_headers(token))
    assert read_tampered.status_code == 500
    assert plaintext not in read_tampered.text


def test_aad_blocks_swapped_owner_row(client: TestClient, db_session: Session) -> None:
    _, alice_token = register_and_login(client, email="alice@example.com", full_name="Alice")
    bob, bob_token = register_and_login(client, email="bob@example.com", full_name="Bob")

    created = client.post(
        "/secrets",
        headers=auth_headers(alice_token),
        json={"title": "Alice Private", "plaintext": "ONLY_FOR_ALICE"},
    )
    secret_id = uuid.UUID(created.json()["id"])

    # Simulate an attacker with DB write access changing owner_id to Bob
    rec = db_session.scalar(select(SecretRecord).where(SecretRecord.id == secret_id))
    assert rec is not None
    rec.owner_id = uuid.UUID(bob["id"])
    db_session.commit()

    # Decryption MUST fail because AAD still binds ciphertext to Alice's owner_id
    res = client.get(f"/secrets/{secret_id}", headers=auth_headers(bob_token))
    assert res.status_code == 500
    assert "ONLY_FOR_ALICE" not in res.text


def test_invalid_aes_key_fails_startup_validation() -> None:
    bad_settings = Settings(
        database_url="sqlite:///:memory:",
        aes_master_key=base64.b64encode(b"too-short").decode("ascii"),
        jwt_secret_key="x" * 40,
    )
    try:
        validate_security_config(bad_settings)
        assert False, "Expected RuntimeError for short AES key"
    except RuntimeError as exc:
        assert "32 bytes" in str(exc)


# ---------------------------------------------------------------------------
# 4. Unauthorized Cross-User Access (IDOR / BOLA) Tests
# ---------------------------------------------------------------------------


def test_cross_user_access_blocked_everywhere(client: TestClient) -> None:
    _, alice_token = register_and_login(client, email="alice@example.com", full_name="Alice")
    _, bob_token = register_and_login(client, email="bob@example.com", full_name="Bob")

    secret = client.post(
        "/secrets",
        headers=auth_headers(alice_token),
        json={"title": "Alice Bank PIN", "plaintext": "4321"},
    ).json()
    secret_id = secret["id"]

    cap = client.post(
        f"/secrets/{secret_id}/share",
        headers=auth_headers(alice_token),
        json={"expires_in_minutes": 10},
    ).json()
    cap_id = cap["id"]

    # Bob must get 404 on every owner operation targeting Alice's resources
    assert client.get(f"/secrets/{secret_id}", headers=auth_headers(bob_token)).status_code == 404
    assert client.delete(f"/secrets/{secret_id}", headers=auth_headers(bob_token)).status_code == 404
    assert client.post(
        f"/secrets/{secret_id}/share",
        headers=auth_headers(bob_token),
        json={"expires_in_minutes": 5},
    ).status_code == 404
    assert client.get(
        f"/secrets/{secret_id}/capabilities", headers=auth_headers(bob_token)
    ).status_code == 404
    assert client.post(
        f"/capabilities/{cap_id}/revoke", headers=auth_headers(bob_token)
    ).status_code == 404

    # Bob's listing must be empty
    assert client.get("/secrets", headers=auth_headers(bob_token)).json() == []


# ---------------------------------------------------------------------------
# 5. Capability-Code Authorization Tests
# ---------------------------------------------------------------------------


def test_capability_hashed_storage_max_uses_expiry_and_revocation(
    client: TestClient, db_session: Session
) -> None:
    _, alice_token = register_and_login(client, email="alice@example.com", full_name="Alice")
    secret_id = client.post(
        "/secrets",
        headers=auth_headers(alice_token),
        json={"title": "Temp Share", "plaintext": "SHARED_SECRET_VALUE"},
    ).json()["id"]

    # One-time capability code
    share = client.post(
        f"/secrets/{secret_id}/share",
        headers=auth_headers(alice_token),
        json={"expires_in_minutes": 15, "max_uses": 1, "permission": "read"},
    ).json()
    raw_code = share["capability_code"]
    cap_id = uuid.UUID(share["id"])

    # Raw token must NEVER be stored in DB
    db_cap = db_session.scalar(select(CapabilityToken).where(CapabilityToken.id == cap_id))
    assert db_cap is not None
    assert db_cap.token_hash != raw_code
    assert len(db_cap.token_hash) == 64

    # Redeem 1st time via POST body (no JWT required)
    first = client.post("/shared/redeem", json={"capability_code": raw_code})
    assert first.status_code == 200
    assert first.json()["plaintext"] == "SHARED_SECRET_VALUE"
    assert first.json()["remaining_uses"] == 0

    # Redeem 2nd time -> exhausted -> generic 403
    second = client.post("/shared/redeem", json={"capability_code": raw_code})
    assert second.status_code == 403

    # Unknown code -> identical generic 403
    unknown = client.post("/shared/redeem", json={"capability_code": "A" * 43})
    assert unknown.status_code == 403
    assert unknown.json()["detail"] == second.json()["detail"]

    # Revocation test
    share2 = client.post(
        f"/secrets/{secret_id}/share",
        headers=auth_headers(alice_token),
        json={"expires_in_minutes": 15, "max_uses": 5},
    ).json()
    revoke = client.post(
        f"/capabilities/{share2['id']}/revoke", headers=auth_headers(alice_token)
    )
    assert revoke.status_code == 200
    assert client.get(f"/shared/{share2['capability_code']}").status_code == 403

    # Expiration test
    share3 = client.post(
        f"/secrets/{secret_id}/share",
        headers=auth_headers(alice_token),
        json={"expires_in_minutes": 15},
    ).json()
    cap3 = db_session.scalar(
        select(CapabilityToken).where(CapabilityToken.id == uuid.UUID(share3["id"]))
    )
    assert cap3 is not None
    cap3.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db_session.commit()
    assert client.post("/shared/redeem", json={"capability_code": share3["capability_code"]}).status_code == 403


# ---------------------------------------------------------------------------
# 6. Hardening, Safe Logging & Rate-Limit Tests
# ---------------------------------------------------------------------------


def test_security_headers_and_redacted_logs(
    client: TestClient, db_session: Session
) -> None:
    user, token = register_and_login(client, email="alice@example.com", full_name="Alice")
    plaintext = "NEVER_APPEAR_IN_LOGS"
    secret_id = client.post(
        "/secrets",
        headers=auth_headers(token),
        json={"title": "Log Check", "plaintext": plaintext},
    ).json()["id"]
    raw_code = client.post(
        f"/secrets/{secret_id}/share",
        headers=auth_headers(token),
        json={"expires_in_minutes": 10},
    ).json()["capability_code"]

    res = client.get("/audit-logs", headers=auth_headers(token))
    assert res.status_code == 200
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["referrer-policy"] == "no-referrer"
    assert res.headers["cache-control"] == "no-store"

    # Confirm no sensitive strings exist anywhere in audit_logs
    all_logs = str([log.detail for log in db_session.scalars(select(AuditLog)).all()])
    assert plaintext not in all_logs
    assert raw_code not in all_logs
    assert token not in all_logs
    assert "StrongPass!123" not in all_logs

    # Confirm URL path redaction for GET /shared/{code}
    assert _sanitize_path_for_logs(f"/shared/{raw_code}") == "/shared/[REDACTED]"
    assert _sanitize_path_for_logs("/shared/redeem") == "/shared/redeem"
    assert user["email"] == "alice@example.com"


def test_rate_limiter_blocks_burst_login_attempts(client: TestClient) -> None:
    original_max = rate_limiter.max_requests
    rate_limiter.max_requests = 3
    try:
        for _ in range(3):
            r = client.post(
                "/auth/login",
                json={"email": "alice@example.com", "password": "WrongPassword!1"},
            )
            assert r.status_code == 401
        blocked = client.post(
            "/auth/login",
            json={"email": "alice@example.com", "password": "WrongPassword!1"},
        )
        assert blocked.status_code == 429
    finally:
        rate_limiter.max_requests = original_max


def test_dashboard_ui_served_with_strict_csp(client: TestClient) -> None:
    res = client.get("/")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
    assert "SecureVault" in res.text
    assert "script-src 'self'" in res.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in res.headers["content-security-policy"]
    assert res.headers["x-frame-options"] == "DENY"

    js_res = client.get("/static/app.js")
    assert js_res.status_code == 200
    css_res = client.get("/static/styles.css")
    assert css_res.status_code == 200
