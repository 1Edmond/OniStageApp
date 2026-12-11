import logging

import pytest
from fastapi.testclient import TestClient

from scam_guard.config import Settings
from scam_guard.core.privacy import PrivacyLogFilter
from scam_guard.main import configure_logging, create_configured_app


def test_configured_app_starts_without_bot_tokens(tmp_path):
    settings = Settings(
        privacy_secret_salt="test-salt-main",
        database_path=tmp_path / "main.db",
        ml_model_path=tmp_path / "missing-model.joblib",
        telegram_bot_token=None,
        max_bot_token=None,
        _env_file=None,
    )
    app = create_configured_app(settings, train_if_missing=False)
    with TestClient(app) as client:
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["active_adapters"] == []
        assert data["ml_loaded"] is False


def test_configured_app_trains_model_if_missing_when_enabled(tmp_path):
    model_path = tmp_path / "trained.joblib"
    settings = Settings(
        privacy_secret_salt="test-salt-main-2",
        database_path=tmp_path / "main2.db",
        ml_model_path=model_path,
        telegram_bot_token=None,
        max_bot_token=None,
        _env_file=None,
    )
    app = create_configured_app(settings, train_if_missing=True)
    with TestClient(app) as client:
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        assert resp.json()["ml_loaded"] is True
        assert model_path.exists()


def test_configured_app_fails_fast_when_privacy_salt_missing(tmp_path):
    settings = Settings(
        privacy_secret_salt="",
        database_path=tmp_path / "main3.db",
        ml_model_path=tmp_path / "missing.joblib",
        _env_file=None,
    )
    with pytest.raises(ValueError, match="PRIVACY_SECRET_SALT"):
        create_configured_app(settings, train_if_missing=False)


def test_configure_logging_attaches_privacy_filter_idempotently():
    configure_logging()
    configure_logging()

    root_logger = logging.getLogger()
    for handler in root_logger.handlers:
        privacy_filters = [f for f in handler.filters if isinstance(f, PrivacyLogFilter)]
        assert len(privacy_filters) == 1

    app_logger = logging.getLogger("scam_guard")
    app_filters = [f for f in app_logger.filters if isinstance(f, PrivacyLogFilter)]
    assert len(app_filters) == 1


def test_configured_app_starts_and_stops_conditional_adapters(tmp_path, monkeypatch):
    events: list[str] = []

    class _FakeAdapter:
        def __init__(self, name: str) -> None:
            self.name = name

        async def start(self) -> None:
            events.append(f"start:{self.name}")

        async def stop(self) -> None:
            events.append(f"stop:{self.name}")

    monkeypatch.setattr(
        "scam_guard.main.TelegramAdapter",
        lambda **kwargs: _FakeAdapter("telegram"),
    )
    monkeypatch.setattr(
        "scam_guard.main.MaxAdapter",
        lambda **kwargs: _FakeAdapter("max"),
    )

    settings = Settings(
        privacy_secret_salt="test-salt-adapters",
        database_path=tmp_path / "main4.db",
        ml_model_path=tmp_path / "missing-model.joblib",
        telegram_bot_token="tg-token",
        max_bot_token="max-token",
        _env_file=None,
    )
    app = create_configured_app(settings, train_if_missing=False)
    with TestClient(app) as client:
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        assert resp.json()["active_adapters"] == ["telegram", "max"]
        assert "start:telegram" in events
        assert "start:max" in events

    assert "stop:telegram" in events
    assert "stop:max" in events


def test_lifespan_stops_started_adapters_when_second_adapter_start_fails(tmp_path, monkeypatch):
    events: list[str] = []

    class _FakeAdapter:
        def __init__(self, name: str, *, fail_start: bool = False) -> None:
            self.name = name
            self.fail_start = fail_start

        async def start(self) -> None:
            events.append(f"start:{self.name}")
            if self.fail_start:
                raise RuntimeError("start failed")

        async def stop(self) -> None:
            events.append(f"stop:{self.name}")

    monkeypatch.setattr(
        "scam_guard.main.TelegramAdapter",
        lambda **kwargs: _FakeAdapter("telegram"),
    )
    monkeypatch.setattr(
        "scam_guard.main.MaxAdapter",
        lambda **kwargs: _FakeAdapter("max", fail_start=True),
    )

    settings = Settings(
        privacy_secret_salt="test-salt-start-fail",
        database_path=tmp_path / "main5.db",
        ml_model_path=tmp_path / "missing-model.joblib",
        telegram_bot_token="tg-token",
        max_bot_token="max-token",
        _env_file=None,
    )
    app = create_configured_app(settings, train_if_missing=False)
    with pytest.raises(RuntimeError, match="start failed"), TestClient(app):
        pass

    assert "start:telegram" in events
    assert "stop:telegram" in events
    assert "stop:max" in events


def test_lifespan_stops_remaining_adapters_when_first_adapter_stop_fails(tmp_path, monkeypatch):
    events: list[str] = []

    class _FakeAdapter:
        def __init__(self, name: str, *, fail_stop: bool = False) -> None:
            self.name = name
            self.fail_stop = fail_stop

        async def start(self) -> None:
            events.append(f"start:{self.name}")

        async def stop(self) -> None:
            events.append(f"stop:{self.name}")
            if self.fail_stop:
                raise RuntimeError("stop failed")

    monkeypatch.setattr(
        "scam_guard.main.TelegramAdapter",
        lambda **kwargs: _FakeAdapter("telegram", fail_stop=True),
    )
    monkeypatch.setattr(
        "scam_guard.main.MaxAdapter",
        lambda **kwargs: _FakeAdapter("max"),
    )

    settings = Settings(
        privacy_secret_salt="test-salt-stop-fail",
        database_path=tmp_path / "main6.db",
        ml_model_path=tmp_path / "missing-model.joblib",
        telegram_bot_token="tg-token",
        max_bot_token="max-token",
        _env_file=None,
    )
    app = create_configured_app(settings, train_if_missing=False)
    with TestClient(app) as client:
        assert client.get("/api/v1/health").status_code == 200

    assert "stop:telegram" in events
    assert "stop:max" in events
