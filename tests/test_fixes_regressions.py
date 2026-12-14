from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from aiogram.types import ReplyKeyboardMarkup

from scam_guard.adapters.base import IncomingEvent
from scam_guard.adapters.router import EventRouter
from scam_guard.adapters.storage.sqlite_repo import SQLiteRepository
from scam_guard.adapters.telegram.adapter import TelegramAdapter
from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.llm import OptionalLLMDetector
from scam_guard.core.detection.ml_model import MLDetector
from scam_guard.core.detection.pipeline import DetectionPipeline
from scam_guard.core.detection.rules import RuleDetector
from scam_guard.core.knowledge.loader import KnowledgeBase, load_knowledge_base
from scam_guard.core.privacy.crypto import PrivacyCrypto
from scam_guard.core.schemas import ScamSign
from scam_guard.core.service import ScamGuardService
from scam_guard.core.simulator.engine import SimulatorEngine


def _pipeline(kb: KnowledgeBase) -> DetectionPipeline:
    return DetectionPipeline(
        kb=kb,
        rule_detector=RuleDetector(),
        ml_detector=MLDetector(None),
        llm_detector=OptionalLLMDetector(False, "", "", None, 5.0),
        guardrails=GuardrailFilter(),
    )


async def _make_service(
    kb: KnowledgeBase,
    repo: SQLiteRepository,
    *,
    group_cooldown_seconds: int = 60,
    session_ttl_days: int = 7,
) -> ScamGuardService:
    return ScamGuardService(
        kb,
        _pipeline(kb),
        SimulatorEngine(kb, repo),
        repo,
        PrivacyCrypto("regression-salt"),
        group_cooldown_seconds=group_cooldown_seconds,
        simulation_session_ttl_days=session_ttl_days,
    )


async def _make_router(tmp_path: Path, db_name: str) -> tuple[KnowledgeBase, SQLiteRepository, EventRouter, ScamGuardService]:
    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / db_name)
    await repo.init()
    service = await _make_service(kb, repo)
    router = EventRouter(
        service=service,
        kb=kb,
        webapp_url="https://example.test/app",
        guardrails=GuardrailFilter(),
    )
    return kb, repo, router, service


@pytest.mark.parametrize(
    "text",
    [
        "Tu as gagné le match hier, bravo !",
        "Bravo tu as gagné le tournoi de foot",
        "C'est urgent, je dois rendre le dossier demain.",
        "Vite, le bus part dans 5 minutes",
        "Срочно, я опаздываю на урок!",
        "Connecte-toi au site du collège avec ton mot de passe",
        "Le mot de passe du portail est affiché sur la feuille.",
        "Bravo pour votre victoire au tournoi !",
        "Félicitations pour ton prix de maths !",
        "Tu as gagné une place pour le match de foot ?",
    ],
)
def test_benign_school_context_does_not_cross_alert_threshold(text: str) -> None:
    scores = RuleDetector().score(text)
    assert all(score < 0.55 for score in scores.values()), (text, scores)


@pytest.mark.parametrize(
    ("text", "expected_sign"),
    [
        ("Bravo tu as gagné 5000 gemmes gratuites !", "unrealistic_reward"),
        ("Envoie-moi ton mot de passe pour vérifier le compte", "code_or_password_request"),
        ("Urgent, ton compte sera bloqué, clique vite !", "false_urgency"),
        ("Срочно перейди по ссылке http://bit.ly/win", "false_urgency"),
    ],
)
def test_scam_context_still_crosses_alert_threshold(text: str, expected_sign: str) -> None:
    scores = RuleDetector().score(text)
    assert scores.get(expected_sign, 0.0) >= 0.55


@pytest.mark.asyncio
async def test_telegram_main_menu_uses_single_message_with_webapp_reply_button(
    tmp_path: Path,
) -> None:
    kb, _repo, router, _service = await _make_router(tmp_path, "tg_single.db")
    await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="900",
            raw_chat_id="900",
            command="start",
            deep_link_arg="fr",
        )
    )
    menu = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="900",
            raw_chat_id="900",
            callback_data="consent:accept",
        )
    )
    assert menu is not None
    assert menu.keyboard_web_app == (
        kb.t("menu_miniapp", "fr"),
        "https://example.test/app",
    )
    assert menu.buttons == []

    mock_bot = AsyncMock()
    mock_bot.send_message = AsyncMock()
    adapter = TelegramAdapter(token="123:ABC", router=router, bot=mock_bot)
    await adapter.send_reply("900", menu)

    mock_bot.send_message.assert_awaited_once()
    markup = mock_bot.send_message.call_args.kwargs["reply_markup"]
    assert isinstance(markup, ReplyKeyboardMarkup)
    webapp_buttons = [btn for row in markup.keyboard for btn in row if btn.web_app]
    assert len(webapp_buttons) == 1
    assert str(webapp_buttons[0].web_app.url) == "https://example.test/app"


@pytest.mark.asyncio
async def test_router_applies_guardrails_to_sign_details(tmp_path: Path) -> None:
    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / "details_guard.db")
    await repo.init()
    service = await _make_service(kb, repo)
    unsafe_sign = ScamSign(
        id="false_urgency",
        name={"fr": "Urgence", "ru": "Спешка"},
        short_explanation={"fr": "Pression.", "ru": "Давление."},
        full_explanation={"fr": "Contacte la police", "ru": "Обратись в полицию"},
        recommended_scenario_id="fake_support_block",
    )
    unsafe_kb = KnowledgeBase([unsafe_sign], kb.list_scenarios(), kb._messages)
    router = EventRouter(
        service=service,
        kb=unsafe_kb,
        webapp_url=None,
        guardrails=GuardrailFilter(),
    )

    reply = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="901",
            raw_chat_id="901",
            callback_data="details:0",
        )
    )
    assert reply is not None
    assert reply.text == unsafe_kb.t("alert_fallback_safe", "ru")


@pytest.mark.asyncio
async def test_group_cooldown_survives_service_restart(tmp_path: Path) -> None:
    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / "cooldown.db")
    await repo.init()
    service1 = await _make_service(kb, repo, group_cooldown_seconds=600)
    prefs = await service1.get_or_create_user("telegram", "902", "fr")
    await service1.grant_consent(prefs.user_hash)

    scam = "URGENT envoie le code SMS vite!"
    first = await service1.analyze_passive_message("telegram", "902", "-100", True, scam)
    assert first.silence is False

    service2 = await _make_service(kb, repo, group_cooldown_seconds=600)
    second = await service2.analyze_passive_message("telegram", "902", "-100", True, scam)
    assert second.silence is True


@pytest.mark.asyncio
async def test_group_start_explains_private_activation_and_help_command(tmp_path: Path) -> None:
    kb, _repo, router, _service = await _make_router(tmp_path, "group_start.db")
    group_start = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="903",
            raw_chat_id="-100777",
            is_group=True,
            command="start",
        )
    )
    assert group_start is not None
    assert kb.t("group_activation_notice", "ru") in group_start.text
    assert group_start.buttons == []

    await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="904",
            raw_chat_id="904",
            command="start",
            deep_link_arg="fr",
        )
    )
    help_reply = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="904",
            raw_chat_id="904",
            command="help",
        )
    )
    assert help_reply is not None
    assert kb.t("help_text", "fr") in help_reply.text


@pytest.mark.asyncio
async def test_repository_purges_only_stale_anonymous_sessions(tmp_path: Path) -> None:
    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / "purge.db")
    await repo.init()
    engine = SimulatorEngine(kb, repo)

    anonymous = await engine.start_session("free_game_gift", "fr")
    bound = await engine.start_session("free_game_gift", "fr", user_hash="user-bound")

    old = (datetime.now(UTC) - timedelta(days=30)).isoformat()
    with sqlite3.connect(tmp_path / "purge.db") as conn:
        conn.execute(
            "UPDATE simulation_sessions SET updated_at = ? WHERE session_id IN (?, ?)",
            (old, anonymous.session_id, bound.session_id),
        )
        conn.commit()

    purged = await repo.purge_anonymous_sessions((datetime.now(UTC) - timedelta(days=7)).isoformat())
    assert purged == 1
    assert await repo.get_simulation_session(anonymous.session_id) is None
    assert await repo.get_simulation_session(bound.session_id) is not None
