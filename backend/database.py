"""SQLAlchemy database engine, session factory, and initialization."""

from collections.abc import Generator

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from backend.config import DATABASE_URL

is_sqlite = DATABASE_URL.startswith("sqlite")
connect_args = {"check_same_thread": False, "timeout": 15} if is_sqlite else {}

engine = create_engine(DATABASE_URL, connect_args=connect_args, future=True)

if is_sqlite:

    @event.listens_for(engine, "connect")
    def _configure_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA busy_timeout=5000")
        finally:
            cursor.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


class Base(DeclarativeBase):
    """Base declarative class for all ORM models."""


def _ensure_additive_columns() -> None:
    """Safely add newly introduced columns to existing SQLite tables without losing data."""
    if not is_sqlite:
        return
    with engine.begin() as conn:
        cols = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(sessions)")).fetchall()
        }
        if cols and "composite_key" not in cols:
            conn.execute(text("ALTER TABLE sessions ADD COLUMN composite_key VARCHAR(80) DEFAULT ''"))
        if cols and "account_key" not in cols:
            conn.execute(text("ALTER TABLE sessions ADD COLUMN account_key VARCHAR(80)"))
        if cols and "watermark_id" not in cols:
            conn.execute(text("ALTER TABLE sessions ADD COLUMN watermark_id VARCHAR(24) DEFAULT ''"))
        if cols:
            conn.execute(
                text("CREATE INDEX IF NOT EXISTS ix_sessions_watermark_id ON sessions (watermark_id)")
            )
            missing_rows = conn.execute(
                text("SELECT session_id FROM sessions WHERE watermark_id IS NULL OR watermark_id = ''")
            ).fetchall()
            if missing_rows:
                from backend.modules.spectator import derive_watermark_id

                for (sid,) in missing_rows:
                    conn.execute(
                        text("UPDATE sessions SET watermark_id = :wm WHERE session_id = :sid"),
                        {"wm": derive_watermark_id(sid), "sid": sid},
                    )


def init_db() -> None:
    """Create all database tables and apply safe additive column migrations."""
    import backend.models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _ensure_additive_columns()


def get_db() -> Generator[Session, None, None]:
    """Yield a database session per request and ensure closure."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
