"""Pytest fixtures providing isolated test database and FastAPI TestClient."""

from collections.abc import Generator
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from pixelcipher.core.config import get_settings
from pixelcipher.core.rate_limit import rate_limiter
from pixelcipher.main import create_app
from pixelcipher.models.database import Base, get_engine, get_session_factory


@pytest.fixture(autouse=True)
def reset_rate_limiter() -> Generator[None, None, None]:
    """Reset in-memory rate-limiter buckets between tests."""
    rate_limiter.reset()
    yield
    rate_limiter.reset()


@pytest.fixture()
def test_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Configure isolated SQLite database and test JWT secret."""
    db_path = tmp_path / "test_pixelcipher.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("JWT_SECRET_KEY", "test-only-secret-key-do-not-use-in-prod-1234567890")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("RATE_LIMIT_AUTH_MAX", "20")
    monkeypatch.setenv("RATE_LIMIT_BENCHMARK_MAX", "10")
    monkeypatch.setenv("RATE_LIMIT_UPLOAD_MAX", "100")

    get_settings.cache_clear()
    get_engine.cache_clear()

    engine = get_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(bind=engine)
    yield db_path

    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    get_engine.cache_clear()
    get_settings.cache_clear()


@pytest.fixture()
def client(test_env: Path) -> Generator[TestClient, None, None]:
    """Yield FastAPI TestClient bound to the isolated test database."""
    app = create_app()
    with TestClient(app) as tc:
        yield tc


@pytest.fixture()
def db_session(test_env: Path):
    """Yield direct SQLAlchemy Session for database inspection (TC-18, TC-24)."""
    factory = get_session_factory()
    session = factory()
    try:
        yield session
    finally:
        session.close()


def signup_and_login(client: TestClient, username: str, password: str = "StrongPass!2026") -> dict:
    """Helper to register and log in a user and return Authorization header + user info."""
    r1 = client.post(
        "/api/v1/pixelcipher/auth/signup",
        json={"username": username, "password": password},
    )
    assert r1.status_code == 201, r1.text
    r2 = client.post(
        "/api/v1/pixelcipher/auth/login",
        json={"username": username, "password": password},
    )
    assert r2.status_code == 200, r2.text
    token = r2.json()["data"]["access_token"]
    return {
        "headers": {"Authorization": f"Bearer {token}"},
        "token": token,
        "user": r2.json()["data"]["user"],
    }
