"""Database configuration shared by the application and Alembic."""

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import URL
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.app.core.config import create_settings


PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_SQLITE_PATH = PROJECT_ROOT / "darkweb.db"


def get_database_url() -> str:
    """Return the configured database URL without embedding credentials in code."""
    # Use settings which reads from .env
    return create_settings().database_url


def create_database_engine(database_url: str | None = None) -> Engine:
    """Build an engine that works for SQLite now and PostgreSQL later."""
    url = database_url or get_database_url()
    options: dict[str, object] = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        options["connect_args"] = {"check_same_thread": False}
    else:
        # PostgreSQL connection pool settings
        options["pool_size"] = 5
        options["max_overflow"] = 10
        options["pool_timeout"] = 30
        options["pool_recycle"] = 1800

    database_engine = create_engine(url, **options)

    if url.startswith("sqlite"):

        @event.listens_for(database_engine, "connect")
        def enable_sqlite_foreign_keys(dbapi_connection: object, _: object) -> None:
            cursor = dbapi_connection.cursor()  # type: ignore[union-attr]
            try:
                cursor.execute("PRAGMA foreign_keys=ON")
            finally:
                cursor.close()

    return database_engine


DATABASE_URL = get_database_url()
engine = create_database_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db() -> Generator[Session, None, None]:
    """Provide a request-scoped SQLAlchemy session when API routes are added."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
