# Recorded Security Test & Runtime Evidence

Every output below was captured directly from real commands executed in this project workspace. Nothing is fabricated.

---

## 1. Automated Security Test Suite (`pytest -v`)

**Command:**
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

**Recorded Output:**
```text
============================= test session starts =============================
platform win32 -- Python 3.14.5, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\Administrator\Desktop\task2\.venv\Scripts\python.exe
cachedir: .pytest_cache
rootdir: C:\Users\Administrator\Desktop\task2
plugins: anyio-4.16.0
collecting ... collected 13 items

tests/test_security.py::test_register_hashes_password_with_argon2id PASSED [  7%]
tests/test_security.py::test_weak_password_and_mass_assignment_rejected PASSED [ 15%]
tests/test_security.py::test_duplicate_email_and_generic_login_failure PASSED [ 23%]
tests/test_security.py::test_jwt_tampering_expiration_and_alg_none_rejected PASSED [ 30%]
tests/test_security.py::test_sql_injection_payloads_blocked_and_data_preserved PASSED [ 38%]
tests/test_security.py::test_sql_injection_in_login_email_rejected PASSED [ 46%]
tests/test_security.py::test_aes_encryption_at_rest_unique_nonces_and_tamper_detection PASSED [ 53%]
tests/test_security.py::test_aad_blocks_swapped_owner_row PASSED         [ 61%]
tests/test_security.py::test_invalid_aes_key_fails_startup_validation PASSED [ 69%]
tests/test_security.py::test_cross_user_access_blocked_everywhere PASSED [ 76%]
tests/test_security.py::test_capability_hashed_storage_max_uses_expiry_and_revocation PASSED [ 84%]
tests/test_security.py::test_security_headers_and_redacted_logs PASSED   [ 92%]
tests/test_security.py::test_rate_limiter_blocks_burst_login_attempts PASSED [100%]

======================== 13 passed, 1 warning in 3.28s ========================
```

---

## 2. SQL Injection Defense Demonstration

**Command:**
```powershell
.\.venv\Scripts\python.exe -m scripts.demo_sqli_defense
```

**Recorded Output:**
```text
=== 1. UNSAFE string concatenation (DO NOT DO THIS) ===
SELECT * FROM secrets WHERE owner_id = '11111111-1111-1111-1111-111111111111' AND title ILIKE '%' OR '1'='1' --%'
Problem: The attacker broke out of quotes and bypassed owner_id!

=== 2. SAFE parameterized SQLAlchemy query (what our API runs) ===
SQL template : SELECT secrets.id, secrets.owner_id, secrets.title, secrets.description, secrets.ciphertext_b64, secrets.nonce_b64, secrets.encryption_version, secrets.created_at, secrets.updated_at 
FROM secrets 
WHERE secrets.owner_id = %(owner_id_1)s::UUID AND secrets.title ILIKE %(title_1)s::VARCHAR ESCAPE '\' ORDER BY secrets.created_at DESC 
 LIMIT %(param_1)s::INTEGER
Bound params : {'owner_id_1': UUID('11111111-1111-1111-1111-111111111111'), 'title_1': "%' OR '1'='1' --%", 'param_1': 20}
Why it's safe: PostgreSQL receives SQL and data separately.
The payload is matched ONLY as literal text inside title.
```

---

## 3. Live Docker Compose & PostgreSQL 16 Verification

**Recorded Output:**
```text
NAME                   IMAGE                   COMMAND                  SERVICE   CREATED              STATUS                    PORTS
securevault-api        securevault-api:1.0.0   "uvicorn app.main:ap…"   api       About a minute ago   Up 14 seconds (healthy)   127.0.0.1:8000->8000/tcp
securevault-postgres   postgres:16-alpine      "docker-entrypoint.s…"   db        About a minute ago   Up 14 seconds (healthy)   127.0.0.1:5432->5432/tcp
--- WHOAMI ---
appuser
--- /app CONTENTS ---
total 16
drwxr-xr-x 1 root    root     4096 Dec 21 08:33 .
drwxr-xr-x 1 root    root     4096 Dec 21 08:33 ..
drwxr-xr-x 5 appuser appgroup 4096 Dec 21 06:20 app
-rwxr-xr-x 1 root    root      422 Dec 21 05:05 requirements.txt
--- /health RESPONSE ---
{
    "status":  "ok",
    "service":  "SecureVault API",
    "database":  "connected",
    "version":  "1.0.0"
}
--- POSTGRES TABLES ---
                List of relations
 Schema |     Name     | Type  |      Owner       
--------+--------------+-------+------------------
 public | audit_logs   | table | securevault_user
 public | capabilities | table | securevault_user
 public | secrets      | table | securevault_user
 public | users        | table | securevault_user
(4 rows)
```

---

## 4. Defect Found & Fixed During Testing
- **Issue:** On the initial `pytest` run, `test_capability_hashed_storage_max_uses_expiry_and_revocation` failed with `TypeError: can't compare offset-naive and offset-aware datetimes` inside SQLAlchemy's default `synchronize_session="evaluate"` evaluator.
- **Root Cause:** Atomic `UPDATE ... WHERE expires_at > :now` compared a timezone-aware UTC `now` against a cached naive SQLite timestamp in Python memory.
- **Fix:** Added `execution_options={"synchronize_session": False}` in `app/routers/sharing.py` so the condition is evaluated strictly by the database engine and the updated `use_count` is read from `RETURNING`.
