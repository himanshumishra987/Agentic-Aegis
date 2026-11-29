"""SQLAlchemy 2.x database engine, session factory, and SQLite pragma setup."""

from collections.abc import Generator, Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings


def build_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy 2.x engine configured safely for SQLite concurrency."""
    connect_args: dict[str, Any] = {}
    if database_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False

    engine = create_engine(
        database_url,
        connect_args=connect_args,
        future=True,
        pool_pre_ping=True,
    )

    if database_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA busy_timeout=5000;")
            if ":memory:" not in database_url:
                cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.close()

    return engine


_settings: Settings = get_settings()
engine: Engine = build_engine(_settings.database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    """Yield a scoped SQLAlchemy session bound to the active engine."""
    db = Session(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    try:
        yield db
    finally:
        db.close()


def check_db_health(db_engine: Engine | None = None) -> bool:
    """Verify database connectivity using a lightweight read-only query."""
    target_engine = db_engine or engine
    try:
        with target_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


@contextmanager
def immediate_transaction(db_engine: Engine | None = None) -> Iterator[Session]:
    """Execute a SQLite BEGIN IMMEDIATE write transaction with guaranteed rollback on error."""
    target_engine = db_engine or engine
    is_sqlite = target_engine.dialect.name == "sqlite"
    with target_engine.connect() as raw_conn:
        conn = raw_conn.execution_options(isolation_level="AUTOCOMMIT") if is_sqlite else raw_conn
        in_tx = False
        if is_sqlite:
            conn.exec_driver_sql("BEGIN IMMEDIATE")
            in_tx = True
        else:
            conn.begin()
            in_tx = True

        session = Session(bind=conn, autoflush=False, autocommit=False, expire_on_commit=False)
        try:
            yield session
            session.flush()
            if is_sqlite:
                conn.exec_driver_sql("COMMIT")
            else:
                conn.commit()
            in_tx = False
        except Exception:
            try:
                session.rollback()
            except Exception:
                pass
            if in_tx:
                try:
                    if is_sqlite:
                        conn.exec_driver_sql("ROLLBACK")
                    else:
                        conn.rollback()
                except Exception:
                    pass
            raise
        finally:
            session.close()
