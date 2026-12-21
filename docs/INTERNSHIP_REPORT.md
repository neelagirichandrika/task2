# CodeAlpha Cloud Computing Internship — Task 2 Submission Report

## Project Title
**SecureVault API — Cloud-Based Secure Data Protection System**

- **Intern Name:** Neelagiri Chandrika
- **GitHub Repository:** https://github.com/neelagirichandrika/task2
- **Live AWS URL (if deployed):** `<DEPLOY_VIA_docs/AWS_DEPLOYMENT.md_AND_PASTE_URL_HERE>`
- **Submission Date:** 2026-12-21

---

## 1. Executive Summary
This project implements a multi-layered cloud-ready backend API (**SecureVault API**) demonstrating practical defenses against common web and cloud data breaches: SQL injection, weak password storage, plaintext database exposure, unauthorized cross-user data access (IDOR/BOLA), and insecure sharing of sensitive records.

---

## 2. Technology Stack
- **Backend:** Python 3.12 (Docker) / 3.14 (local dev), FastAPI, Pydantic v2, Uvicorn
- **Database & ORM:** PostgreSQL 16, SQLAlchemy 2.x (`psycopg` v3)
- **Security:** `Argon2id` (`argon2-cffi`), `AES-256-GCM` (`cryptography`), `PyJWT`, Python `secrets` CSPRNG, `SHA-256`, `hmac.compare_digest`
- **Testing:** `pytest`, `httpx`
- **Cloud & Containers:** Docker, Docker Compose, Caddy 2 (HTTPS/TLS), AWS EC2 Ubuntu 24.04 LTS

---

## 3. Core Security Controls Implemented

1. **SQL Injection Prevention (`app/security/sql_safety.py`)**
   - All queries use SQLAlchemy parameterized statements with bound variables.
   - `LIKE`/`ILIKE` wildcard characters (`\`, `%`, `_`) are escaped explicitly.
   - Demonstrated side-by-side via `python -m scripts.demo_sqli_defense`.
2. **Authenticated Encryption at Rest (`app/security/encryption.py`)**
   - Sensitive payloads are encrypted using `AES-256-GCM` with a 256-bit key loaded from environment variables.
   - Fresh 96-bit random nonce generated per record.
   - Associated Authenticated Data (`owner_id` + `secret_id`) cryptographically binds ciphertext to its owner row.
3. **Secure Authentication (`app/security/password.py`, `app/security/auth.py`)**
   - Passwords hashed with `Argon2id` (`64 MiB` memory, `t=3`, `p=4`), never stored or returned in plain text.
   - Short-lived JWTs (`30 min`) signed with an explicit algorithm allowlist to prevent `alg: none` confusion.
   - Dummy hash check on missing-email logins reduces timing-based account enumeration.
4. **Capability-Code Authorization (`app/security/capabilities.py`, `app/routers/sharing.py`)**
   - 256-bit random capability codes issued per secret with read-only scope, expiration, optional `max_uses`, and instant revocation.
   - Only SHA-256 hashes are persisted in PostgreSQL; atomic conditional `UPDATE ... RETURNING` prevents race conditions on one-time codes.
   - `POST /shared/redeem` keeps tokens out of URL access logs; `GET /shared/{code}` logs are masked as `/shared/[REDACTED]`.
5. **Defense-in-Depth Hardening (`app/security/middleware.py`, `app/config.py`)**
   - Hardened headers (`nosniff`, `DENY`, `no-referrer`, `Permissions-Policy`, `Cache-Control: no-store`, HSTS in production).
   - Per-IP sliding-window rate limiting on auth and capability endpoints.
   - Fail-fast startup validation rejecting missing/weak secrets.
   - Non-sensitive owner-scoped audit log (`GET /audit-logs`).

---

## 4. Security Testing Evidence

Executed command:
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### Real Defect Caught & Fixed During Testing
During the initial run, `test_capability_hashed_storage_max_uses_expiry_and_revocation` surfaced a `TypeError: can't compare offset-naive and offset-aware datetimes` inside SQLAlchemy's default `synchronize_session="evaluate"` during the atomic `UPDATE`. Fixed by passing `execution_options={"synchronize_session": False}` so the conditional check executes solely in the database engine and returns the authoritative `use_count` via `RETURNING`.

### Final Recorded Test Run Summary
- **Result:** `13 passed, 1 warning in 3.28s`

| Test Case | Security Area | Result |
|---|---|---|
| `test_register_hashes_password_with_argon2id` | Password hashing | PASSED |
| `test_weak_password_and_mass_assignment_rejected` | Input validation | PASSED |
| `test_duplicate_email_and_generic_login_failure` | Auth enumeration defense | PASSED |
| `test_jwt_tampering_expiration_and_alg_none_rejected` | JWT security | PASSED |
| `test_sql_injection_payloads_blocked_and_data_preserved` | SQLi prevention | PASSED |
| `test_sql_injection_in_login_email_rejected` | Input validation / SQLi | PASSED |
| `test_aes_encryption_at_rest_unique_nonces_and_tamper_detection` | AES-256-GCM integrity | PASSED |
| `test_aad_blocks_swapped_owner_row` | AEAD owner binding | PASSED |
| `test_invalid_aes_key_fails_startup_validation` | Secret management | PASSED |
| `test_cross_user_access_blocked_everywhere` | IDOR / BOLA prevention | PASSED |
| `test_capability_hashed_storage_max_uses_expiry_and_revocation` | Capability authorization | PASSED |
| `test_security_headers_and_redacted_logs` | Hardening & safe logging | PASSED |
| `test_rate_limiter_blocks_burst_login_attempts` | Abuse / brute-force defense | PASSED |

---

## 5. Screenshots Checklist (Capture Your Real Evidence!)

Save screenshots under `docs/screenshots/` before final submission:
1. `01_swagger_endpoints.png` — Swagger UI (`/docs`) showing all 13 endpoints grouped by tag.
2. `02_postgres_argon2id.png` — `psql` output showing `$argon2id$` hashes (never plain text).
3. `03_postgres_aes_ciphertext.png` — `psql` output showing Base64 ciphertext & unique nonces.
4. `04_sqli_demo_output.png` — Output of `python -m scripts.demo_sqli_defense`.
5. `05_capability_hash_and_revoke.png` — `psql` showing SHA-256 `token_hash` + `403` after revoke/exhaustion.
6. `06_audit_logs_and_headers.png` — `GET /audit-logs` JSON and hardened response headers.
7. `07_pytest_13_passed.png` — Green terminal output of `pytest -v`.
8. `08_docker_compose_healthy.png` — `docker compose ps` (`healthy`) + `whoami` (`appuser`).
9. `09_aws_ec2_https_health.png` — EC2 instance + `curl https://<your-domain>/health` *(if deployed)*.

---

## 6. Deployment Summary & Cost Safety
- Containerized with non-root `appuser`, read-only root filesystem, dropped Linux capabilities, and isolated Docker bridge network.
- Production AWS architecture (`docker-compose.prod.yml` + `Caddyfile`) places PostgreSQL and FastAPI strictly on the internal network with no public ports (`5432`, `8000`); only Caddy exposes `80`/`443` with automatic Let's Encrypt TLS.
- Enterprise upgrade path documented: ECS Fargate, Amazon RDS (private subnet), AWS Secrets Manager/KMS, ALB, AWS WAF, and CloudWatch Logs.

---

## 7. Known Limitations
- Development/EC2 deployment stores keys in a restricted `.env` file rather than AWS KMS/Secrets Manager.
- Schema creation uses `create_all()` instead of Alembic migrations.
- Rate limiting uses in-memory storage (replace with Redis/AWS WAF for horizontal scaling).
- Secret `title` remains unencrypted to support safe parameterized search.
- JWTs are stateless (no server-side revocation denylist before the 30-minute expiry).

---

## 8. Conclusion
SecureVault API demonstrates how combining input validation, modern password hashing, parameterized queries, authenticated encryption with AAD, hashed expiring capability codes, safe logging, and hardened containerization builds a strong, realistic cloud data protection backend.
