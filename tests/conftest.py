"""
Shared pytest fixtures for SecureVault API security tests.

Uses an isolated in-memory SQLite database (with StaticPool) so tests run fast,
deterministically, and NEVER modify or leak data from your real PostgreSQL database.
Also overrides the app lifespan's create_all cleanly and resets rate limits per test.
"""

from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app
from app.security.middleware import rate_limiter

# Isolated in-memory test database
TEST_DATABASE_URL = "sqlite+pysqlite:///:memory:"

test_engine = create_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(
    bind=test_engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
)


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """Provide a clean database schema for every single test function."""
    Base.metadata.drop_all(bind=test_engine)
    Base.metadata.create_all(bind=test_engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=test_engine)


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient wired to the isolated test DB."""
    rate_limiter.reset()

    def override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    try:
        # Omit `with TestClient(app)` context manager so unit tests do not stall
        # trying to connect to the live PostgreSQL port during lifespan startup.
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()
        rate_limiter.reset()


def register_and_login(
    client: TestClient,
    *,
    email: str,
    full_name: str,
    password: str = "StrongPass!123",
) -> tuple[dict, str]:
    """Helper to register a user, log in, and return (user_json, access_token)."""
    reg = client.post(
        "/auth/register",
        json={"email": email, "full_name": full_name, "password": password},
    )
    assert reg.status_code == 201, reg.text

    login = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    return reg.json(), token


def auth_headers(token: str) -> dict[str, str]:
    """Build Bearer Authorization header dictionary."""
    return {"Authorization": f"Bearer {token}"}
