"""
Database engine, session factory, and declarative base for SQLAlchemy 2.x.
"""

from collections.abc import Generator

from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings

settings = get_settings()

# Create the SQLAlchemy database engine.
# - pool_pre_ping=True verifies connections before reusing them, preventing
#   errors after idle timeouts or database restarts.
# - echo=False prevents SQL statements (and parameters) from leaking into logs.
engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    echo=False,
)

# Session factory: each API request gets its own isolated database session.
SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    """Base class inherited by all ORM database models."""


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency that yields a DB session and always closes it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_database_connection() -> bool:
    """Run a harmless parameterized health query (SELECT 1)."""
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
    return True
