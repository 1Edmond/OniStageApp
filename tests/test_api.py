import hashlib
import hmac
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

from scam_guard.adapters.http.app import create_app
from scam_guard.adapters.http.auth import InitDataError, verify_telegram_init_data
from scam_guard.adapters.storage.sqlite_repo import SQLiteRepository
from scam_guard.config import Settings
from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.llm import OptionalLLMDetector
from scam_guard.core.detection.ml_model import MLDetector
from scam_guard.core.detection.pipeline import DetectionPipeline
from scam_guard.core.detection.rules import RuleDetector
from scam_guard.core.knowledge.loader import load_knowledge_base
from scam_guard.core.privacy.crypto import PrivacyCrypto
from scam_guard.core.service import ScamGuardService
from scam_guard.core.simulator.engine import SimulatorEngine


def _build_init_data(
    bot_token: str,
    user_json: str = '{"id":123}',
    auth_date: int | None = None,
) -> str:
    params = {
        "auth_date": str(auth_date if auth_date is not None else int(time.time())),
        "query_id": "AAH",
        "user": user_json,
    }
    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(params.items()))
    secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
    params["hash"] = hmac.new(
        secret_key,
        data_check_string.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return urlencode(params)


async def _make_service(db_path: Path) -> ScamGuardService:
    kb = load_knowledge_base()
    repo = SQLiteRepository(db_path)
    await repo.init()
    pipeline = DetectionPipeline(
        kb,
        RuleDetector(),
        MLDetector(None),
        OptionalLLMDetector(False, "", "", None, 5.0),
        GuardrailFilter(),
    )
    return ScamGuardService(kb, pipeline, SimulatorEngine(kb, repo), repo, PrivacyCrypto("api-salt"))


def test_verify_telegram_init_data_validation():
    bot_token = "123456:TESTTOKEN"
    valid = _build_init_data(bot_token)
    parsed = verify_telegram_init_data(valid, bot_token)
    assert parsed["query_id"] == "AAH"
    assert '"id":123' in parsed["user"]

    with pytest.raises(InitDataError):
        verify_telegram_init_data("", bot_token)

    with pytest.raises(InitDataError):
        verify_telegram_init_data("auth_date=12345&query_id=AAH", bot_token)

    with pytest.raises(InitDataError):
        verify_telegram_init_data("hash=deadbeef&query_id=AAH", bot_token)

    with pytest.raises(InitDataError):
        verify_telegram_init_data("hash=deadbeef&auth_date=not_an_int", bot_token)

    tampered = valid.replace("AAH", "BBB")
    with pytest.raises(InitDataError):
        verify_telegram_init_data(tampered, bot_token)

    expired = _build_init_data(bot_token, auth_date=int(time.time()) - 90000)
    with pytest.raises(InitDataError):
        verify_telegram_init_data(expired, bot_token, max_age_seconds=86400)

    future = _build_init_data(bot_token, auth_date=int(time.time()) + 300)
    with pytest.raises(InitDataError):
        verify_telegram_init_data(future, bot_token)


@pytest.mark.asyncio
async def test_api_endpoints_and_init_data_auth(tmp_path: Path):
    db_path = tmp_path / "api.db"
    service = await _make_service(db_path)
    settings = Settings(
        privacy_secret_salt="api-salt",
        telegram_bot_token="123456:TESTTOKEN",
        allow_anonymous_webapp=False,
        _env_file=None,
    )
    app = create_app(
        service=service,
        settings=settings,
        ml_loaded=False,
        active_adapters=["telegram"],
    )

    with TestClient(app) as client:
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json() == {
            "status": "ok",
            "ml_loaded": False,
            "active_adapters": ["telegram"],
        }

        signs_fr = client.get("/api/v1/signs?lang=fr")
        assert signs_fr.status_code == 200
        assert len(signs_fr.json()) == 12

        scenarios_ru = client.get("/api/v1/scenarios?lang=ru")
        assert scenarios_ru.status_code == 200
        assert len(scenarios_ru.json()) == 6

        index_resp = client.get("/")
        assert index_resp.status_code == 200
        assert "telegram-web-app.js" in index_resp.text
        assert client.get("/static/styles.css").status_code == 200
        assert client.get("/static/app.js").status_code == 200

        # Missing, tampered, or expired initData -> 401
        assert client.post("/api/v1/analyze", json={"text": "test", "lang": "fr"}).status_code == 401
        assert (
            client.post(
                "/api/v1/analyze",
                json={"text": "test", "lang": "fr"},
                headers={"X-Telegram-Init-Data": "hash=bad&auth_date=1"},
            ).status_code
            == 401
        )
        expired = _build_init_data("123456:TESTTOKEN", auth_date=int(time.time()) - 200000)
        assert (
            client.post(
                "/api/v1/analyze",
                json={"text": "test", "lang": "fr"},
                headers={"X-Telegram-Init-Data": expired},
            ).status_code
            == 401
        )

        valid_header = {"X-Telegram-Init-Data": _build_init_data("123456:TESTTOKEN")}
        benign = client.post(
            "/api/v1/analyze",
            json={"text": "Salut tu viens au foot ?", "lang": "fr"},
            headers=valid_header,
        )
        assert benign.status_code == 200 and benign.json()["silence"] is True

        marker = "API_MARKER_777 URGENT envoie le code SMS vite!"
        scam = client.post(
            "/api/v1/analyze",
            json={"text": marker, "lang": "fr"},
            headers=valid_header,
        )
        assert scam.status_code == 200 and scam.json()["silence"] is False

        # Simulator flow + error boundaries
        assert (
            client.post(
                "/api/v1/simulator/start",
                json={"scenario_id": "unknown", "lang": "fr"},
            ).status_code
            == 404
        )
        assert (
            client.post(
                "/api/v1/simulator/answer",
                json={"session_id": "unknown", "choice_id": "c1"},
            ).status_code
            == 404
        )

        start_resp = client.post(
            "/api/v1/simulator/start",
            json={"scenario_id": "free_game_gift", "lang": "fr"},
        )
        assert start_resp.status_code == 200
        start = start_resp.json()
        assert start["current_step"]["total_steps"] == 3
        sid = start["session_id"]

        # Invalid choice on active session -> 400
        assert (
            client.post(
                "/api/v1/simulator/answer",
                json={"session_id": sid, "choice_id": "invalid_choice_xyz"},
            ).status_code
            == 400
        )

        # Complete all 3 steps using first choice each turn
        progress = start
        while not progress["completed"]:
            cid = progress["current_step"]["choices"][0]["id"]
            ans = client.post(
                "/api/v1/simulator/answer",
                json={"session_id": sid, "choice_id": cid},
            )
            assert ans.status_code == 200
            progress = ans.json()
        assert progress["score"] is not None
        assert (
            client.post(
                "/api/v1/simulator/answer",
                json={"session_id": sid, "choice_id": "c1"},
            ).status_code
            == 400
        )

    with sqlite3.connect(db_path) as conn:
        dump = "\n".join(conn.iterdump())
    assert "API_MARKER_777" not in dump


@pytest.mark.asyncio
async def test_analyze_allows_anonymous_when_configured(tmp_path: Path):
    service = await _make_service(tmp_path / "anon.db")
    settings = Settings(
        privacy_secret_salt="api-salt",
        telegram_bot_token="123456:TESTTOKEN",
        allow_anonymous_webapp=True,
        _env_file=None,
    )
    app = create_app(service=service, settings=settings)

    with TestClient(app) as client:
        resp = client.post("/api/v1/analyze", json={"text": "Привет, как дела?"})
        assert resp.status_code == 200
        assert resp.json()["silence"] is True


def test_webapp_static_copy_respects_guardrails():
    webapp_dir = Path("src/scam_guard/webapp")
    guardrails = GuardrailFilter()
    for filename in ("index.html", "app.js"):
        content = (webapp_dir / filename).read_text(encoding="utf-8")
        assert guardrails.is_safe(content), f"Guardrail violation detected in {filename}"
