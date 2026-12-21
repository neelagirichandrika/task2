"""
SecureVault API - Application Entry Point (Phase 8: Integrated Security)

Integrates all security layers:
- Fail-fast secret validation (AES-256 key & JWT signing secret)
- PostgreSQL connectivity with SQLAlchemy parameterized queries
- Argon2id password hashing & short-lived JWT authentication
- AES-256-GCM authenticated encryption with AAD owner/record binding
- Capability-code authorization (CSPRNG, SHA-256 hash, expiry, revocation, atomic max_uses)
- Security audit logs (zero sensitive values stored)
- Hardened HTTP headers, redacted request logging, rate limiting, and safe error handling
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import logging
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import SQLAlchemyError

from app import models  # noqa: F401 - Ensures models are registered before create_all
from app.config import get_settings, validate_security_config
from app.database import Base, check_database_connection, engine
from app.routers import audit as audit_router
from app.routers import auth as auth_router
from app.routers import secrets as secrets_router
from app.routers import sharing as sharing_router
from app.security.middleware import SecurityMiddleware

# Configure clean structured logging (never logs passwords, keys, or tokens)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger(__name__)
settings = get_settings()


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Validate security secrets and initialize database tables on startup."""
    validate_security_config(settings)
    logger.info("Security configuration validated successfully.")

    try:
        Base.metadata.create_all(bind=engine)
        logger.info("Database tables verified/created successfully.")
    except SQLAlchemyError:
        logger.warning(
            "Could not connect to PostgreSQL during startup. "
            "Make sure the database container is running."
        )
    yield


app = FastAPI(
    title=settings.app_name,
    description=(
        "Cloud-based secure data protection system demonstrating "
        "SQL injection prevention, AES-256-GCM encryption, Argon2id hashing, "
        "capability-code authorization, and defense-in-depth hardening."
    ),
    version="1.0.0",
    docs_url="/docs" if settings.enable_docs else None,
    redoc_url="/redoc" if settings.enable_docs else None,
    openapi_url="/openapi.json" if settings.enable_docs else None,
    lifespan=lifespan,
)

# Middleware: security headers, redacted access logs, and rate limiting
app.add_middleware(SecurityMiddleware)

# Strict CORS policy (empty list by default = no cross-origin access allowed)
cors_origins = settings.parsed_cors_origins()
if cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Prevent internal stack traces or sensitive data from leaking in 500 responses."""
    logger.error(
        "Unhandled error: type=%s method=%s path=%s",
        type(exc).__name__,
        request.method,
        "/shared/[REDACTED]"
        if request.url.path.startswith("/shared/") and request.url.path != "/shared/redeem"
        else request.url.path,
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An unexpected internal error occurred."},
    )


# Register API routers
app.include_router(auth_router.router)
app.include_router(secrets_router.router)
app.include_router(sharing_router.router)
app.include_router(audit_router.router)

# Serve the SecureVault web dashboard (vanilla HTML/CSS/JS, strict CSP, no CDN)
STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
def dashboard_index() -> FileResponse:
    """Serve the SecureVault Cloud Security Dashboard UI."""
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health", tags=["System"])
def health_check() -> dict[str, str]:
    """Verify both the API server and PostgreSQL database connection."""
    try:
        check_database_connection()
    except SQLAlchemyError as exc:
        logger.error("Database health check failed: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database connection unavailable.",
        ) from exc

    return {
        "status": "ok",
        "service": settings.app_name,
        "database": "connected",
        "version": "1.0.0",
    }
