"""Pytest fixtures for isolated backend foundation verification."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.database import build_engine
from app.main import create_app


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """Create a TestClient backed by an isolated temporary SQLite database."""
    db_file = tmp_path / "test_aegis.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    test_engine = build_engine(db_url)
    monkeypatch.setattr("app.core.database.engine", test_engine)

    test_settings = Settings(database_url=db_url, env="test")
    test_app = create_app(settings=test_settings)
    with TestClient(test_app) as test_client:
        yield test_client
    test_engine.dispose()
