# SecureVault API — Cloud-Based Secure Data Protection System

> **CodeAlpha Cloud Computing Internship — Task 2**  
> A defense-in-depth backend API built with **FastAPI**, **PostgreSQL**, **SQLAlchemy**, **AES-256-GCM**, **Argon2id**, **Capability-Code Authorization**, **Docker**, and **AWS** deployment configuration.

---

## Key Security Capabilities

| Security Control | Implementation | Purpose |
|---|---|---|
| **SQL Injection Prevention** | SQLAlchemy parameterized queries + escaped `LIKE`/`ILIKE` wildcards (`\`, `%`, `_`) + strict Pydantic validation | Keeps SQL templates and user data strictly separated so malicious SQL executes as plain text only. |
| **Encryption at Rest** | `AES-256-GCM` with unique 96-bit random nonce per record + Associated Authenticated Data (`owner_id` + `secret_id`) | Ensures confidentiality *and* tamper detection; blocks row-swapping attacks inside PostgreSQL. |
| **Password Security** | `Argon2id` (`64 MiB` memory, `t=3`, `p=4`) + per-password random salt + timing-equalized dummy check | Resists GPU brute-force cracking and reduces timing-based email enumeration. |
| **Authentication** | Short-lived signed JWT (`30 min`), explicit allowed algorithm, `jti`, fail-fast secret validation | Prevents token forgery and `alg: none` algorithm-confusion attacks. |
| **Capability-Code Authorization** | 256-bit CSPRNG token (`secrets.token_urlsafe(32)`), stored strictly as `SHA-256` hash, constant-time compare, expiry, revocation, atomic `max_uses` update | Grants temporary read-only access to *one* secret without sharing passwords or full account access. |
| **Cross-User Access Control** | Strict `owner_id` scoping on reads, searches, deletes, shares, revocations, and audit logs (`404` on mismatch) | Prevents IDOR / BOLA and avoids confirming whether another user's UUID exists. |
| **Hardening & Observability** | `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`, HSTS (prod), redacted `/shared/[REDACTED]` logs, per-IP rate limiting, safe `500` handler | Defense in depth against leaking tokens, stack traces, or sensitive data. |
| **Container & Cloud Hardening** | Non-root user (`appuser`), `read_only` rootfs, `cap_drop: ALL`, `no-new-privileges`, private DB network, Caddy automatic HTTPS | Minimizes blast radius in Docker and AWS deployments. |

---

## System Architecture

```mermaid
flowchart LR
    Client["Client / Browser / API Tool"] -->|HTTPS :443| Proxy["Caddy 2 Reverse Proxy<br/>(Automatic TLS)"]
    Proxy -->|Internal Network| API["FastAPI Backend<br/>(Non-root, Read-only FS)"]

    subgraph SecurityLayers["Defense-in-Depth Security Layers"]
        V["Pydantic Input Validation"]
        A["Argon2id & JWT Auth"]
        C["Ownership & Capability Check"]
        E["AES-256-GCM + AAD Engine"]
        M["Security Headers, Rate Limit & Redacted Logs"]
    end

    API --> SecurityLayers
    SecurityLayers -->|Parameterized SQLAlchemy Queries| DB[("PostgreSQL 16<br/>(No Public Port)")]
```

---

## API Endpoints

| Category | Method & Path | Auth Required | Description |
|---|---|---|---|
| **System** | `GET /health` | No | Verifies API and PostgreSQL connectivity |
| **Auth** | `POST /auth/register` | No | Create account with `Argon2id` password hash |
| **Auth** | `POST /auth/login` | No | Authenticate and receive short-lived Bearer JWT |
| **Auth** | `GET /auth/me` | Bearer JWT | View authenticated user profile |
| **Secrets** | `POST /secrets` | Bearer JWT | Encrypt (`AES-256-GCM`) and store secret |
| **Secrets** | `GET /secrets` | Bearer JWT | List your own secret metadata |
| **Secrets** | `GET /secrets/search?q=...` | Bearer JWT | Safely search your own secret titles |
| **Secrets** | `GET /secrets/{secret_id}` | Bearer JWT | Decrypt and read your own secret |
| **Secrets** | `DELETE /secrets/{secret_id}` | Bearer JWT | Delete your secret & cascade capabilities |
| **Sharing** | `POST /secrets/{secret_id}/share` | Bearer JWT | Generate expiring, limited-use capability code |
| **Sharing** | `GET /secrets/{secret_id}/capabilities` | Bearer JWT | List issued capability metadata (no hashes) |
| **Sharing** | `POST /capabilities/{capability_id}/revoke` | Bearer JWT | Immediately revoke a capability code |
| **Sharing** | `POST /shared/redeem` | Capability Code | Redeem via JSON body *(recommended)* |
| **Sharing** | `GET /shared/{capability_code}` | Capability Code | Redeem via URL path *(logged as redacted)* |
| **Audit** | `GET /audit-logs` | Bearer JWT | View your own non-sensitive security audit trail |

---

## Quick Start (Local Development with Docker)

1. **Clone the repository:**
   ```bash
   git clone https://github.com/neelagirichandrika/task2.git
   cd task2
   ```
2. **Create `.env` from `.env.example` and generate strong secrets:**
   ```bash
   cp .env.example .env
   python -c "import secrets, base64; print('DB_PW=' + secrets.token_urlsafe(24)); print('AES_KEY=' + base64.b64encode(secrets.token_bytes(32)).decode()); print('JWT_KEY=' + secrets.token_urlsafe(48))"
   ```
   Paste the generated values into `.env` (never commit `.env`!).
3. **Build and launch both containers:**
   ```bash
   docker compose up --build -d
   docker compose ps
   ```
4. **Open interactive docs:**
   - Health check: `http://127.0.0.1:8000/health`
   - Swagger UI: `http://127.0.0.1:8000/docs`

---

## Running Automated Security Tests

Using a Python virtual environment with dependencies installed (`pip install -r requirements.txt`):

```bash
pytest -v
```

### Verified Test Suite Results (Recorded Run)
- **Result:** `13 passed, 1 warning in 3.28s` *(isolated in-memory SQLite database; does not touch PostgreSQL data)*
- Covers `Argon2id` hashing, weak password & mass-assignment rejection, generic login errors, JWT tampering/expiration/`alg: none`, SQL injection payloads & wildcard escaping, AES-256-GCM tamper detection & AAD row-swap blocking, fail-fast key validation, cross-user IDOR blocking, capability-code hashing/expiration/revocation/`max_uses`, hardened headers, log redaction, and rate limiting.

### Educational SQL Injection Comparison
```bash
python -m scripts.demo_sqli_defense
```
Prints the difference between unsafe string concatenation and the actual bound parameterized PostgreSQL query generated by SQLAlchemy.

---

## AWS Cloud Deployment

See **[docs/AWS_DEPLOYMENT.md](docs/AWS_DEPLOYMENT.md)** for the full step-by-step guide using:
- **EC2 Ubuntu 24.04 LTS** + **Docker Compose** (`docker-compose.prod.yml`)
- **Caddy 2** reverse proxy for automatic Let's Encrypt HTTPS/TLS
- Strict Security Group rules (only `80`, `443`, and SSH `22` restricted to your IP — **no public `5432` or `8000`**)
- Billing budget alerts and clean teardown checklist

---

## Repository Structure

```text
├── app/
│   ├── main.py                  # FastAPI app, middleware, exception handler, routers
│   ├── config.py                # Typed env config + fail-fast secret validation
│   ├── database.py              # SQLAlchemy engine, session factory, health check
│   ├── models.py                # users, secrets, capabilities, audit_logs
│   ├── schemas.py               # Strict Pydantic v2 validation schemas
│   ├── audit_utils.py           # Non-sensitive audit logging helper
│   ├── security/
│   │   ├── password.py          # Argon2id hashing & dummy timing check
│   │   ├── encryption.py        # AES-256-GCM + AAD encrypt/decrypt
│   │   ├── auth.py              # JWT signing/verification & Bearer dependency
│   │   ├── sql_safety.py        # Parameterized search & LIKE wildcard escaping
│   │   ├── capabilities.py      # CSPRNG token gen, SHA-256 hashing & validation
│   │   └── middleware.py        # Security headers, redacted logs & rate limiter
│   └── routers/
│       ├── auth.py              # Register, login, profile
│       ├── secrets.py           # Encrypted CRUD + safe search
│       ├── sharing.py           # Capability share, list, redeem, revoke
│       └── audit.py             # Owner-scoped audit log viewer
├── tests/
│   ├── conftest.py              # Isolated test fixtures
│   └── test_security.py         # 13 automated security tests
├── scripts/
│   └── demo_sqli_defense.py     # Unsafe vs parameterized SQL comparison
├── docs/
│   ├── AWS_DEPLOYMENT.md        # Step-by-step AWS EC2 + HTTPS deployment guide
│   └── INTERNSHIP_REPORT.md     # CodeAlpha Task 2 submission report template
├── Dockerfile                   # Hardened non-root container image
├── docker-compose.yml           # Local stack (FastAPI + PostgreSQL)
├── docker-compose.prod.yml      # AWS stack (+ Caddy HTTPS, private DB & API)
├── Caddyfile                    # Automatic TLS reverse proxy config
├── .dockerignore                # Excludes secrets/tests from container builds
├── .env.example                 # Safe configuration template
├── .gitignore                   # Blocks .env, .venv, keys, logs from Git
└── requirements.txt             # Python dependencies
```

---

## Honest Limitations & Production Roadmap

This project is a genuine, functional backend security implementation, with known scope trade-offs clearly documented:
- **Key Management:** Local/EC2 deployment stores the AES-256 master key in a `chmod 600` `.env` file. Production AWS systems should use **AWS KMS** envelope encryption and **AWS Secrets Manager**.
- **Database Migrations:** Uses `Base.metadata.create_all()` on startup; evolving schemas in production should use **Alembic**.
- **Rate Limiting:** Uses in-memory sliding windows suitable for a single container; multi-instance deployments should move rate limiting to **Redis** or **AWS WAF / API Gateway**.
- **Metadata Visibility:** `secrets.title` is stored unencrypted so it can be searched via parameterized `ILIKE` — users are advised never to place secret values inside titles.
- **Token Revocation:** Access tokens are stateless JWTs (30-minute expiry); production systems requiring immediate logout invalidation should add a server-side denylist/session store.
