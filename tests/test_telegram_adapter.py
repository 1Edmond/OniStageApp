from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiogram.types import InlineKeyboardMarkup, ReplyKeyboardMarkup

from scam_guard.adapters.base import IncomingEvent, OutgoingReply
from scam_guard.adapters.router import EventRouter
from scam_guard.adapters.scheduler import ReminderScheduler
from scam_guard.adapters.storage.sqlite_repo import SQLiteRepository
from scam_guard.adapters.telegram.adapter import TelegramAdapter
from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.llm import OptionalLLMDetector
from scam_guard.core.detection.ml_model import MLDetector
from scam_guard.core.detection.pipeline import DetectionPipeline
from scam_guard.core.detection.rules import RuleDetector
from scam_guard.core.knowledge.loader import load_knowledge_base
from scam_guard.core.privacy.crypto import PrivacyCrypto
from scam_guard.core.service import ScamGuardService
from scam_guard.core.simulator.engine import SimulatorEngine


async def _make_stack(tmp_path: Path, db_name: str = "tg.db", group_cooldown: int = 60):
    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / db_name)
    await repo.init()
    crypto = PrivacyCrypto("tg-salt")
    pipeline = DetectionPipeline(
        kb=kb,
        rule_detector=RuleDetector(),
        ml_detector=MLDetector(None),
        llm_detector=OptionalLLMDetector(False, "", "", None, 5.0),
        guardrails=GuardrailFilter(),
    )
    service = ScamGuardService(
        kb,
        pipeline,
        SimulatorEngine(kb, repo),
        repo,
        crypto,
        group_cooldown_seconds=group_cooldown,
    )
    router = EventRouter(service=service, kb=kb, webapp_url="https://example.test/app")
    return kb, repo, service, router


@pytest.mark.asyncio
async def test_router_onboarding_passive_check_simulator_and_privacy(tmp_path: Path):
    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / "tg.db")
    await repo.init()
    crypto = PrivacyCrypto("tg-salt")
    pipeline = DetectionPipeline(
        kb=kb,
        rule_detector=RuleDetector(),
        ml_detector=MLDetector(None),
        llm_detector=OptionalLLMDetector(False, "", "", None, 5.0),
        guardrails=GuardrailFilter(),
    )
    service = ScamGuardService(kb, pipeline, SimulatorEngine(kb, repo), repo, crypto)
    router = EventRouter(service=service, kb=kb, webapp_url="https://example.test/app")

    start_reply = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="100",
            raw_chat_id="100",
            is_group=False,
            command="start",
            deep_link_arg="fr",
        )
    )
    assert start_reply is not None
    assert any(b.callback_data == "consent:accept" for row in start_reply.buttons for b in row)

    consent_reply = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="100",
            raw_chat_id="100",
            is_group=False,
            callback_data="consent:accept",
        )
    )
    assert consent_reply is not None
    assert consent_reply.keyboard_buttons

    benign_reply = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="100",
            raw_chat_id="100",
            is_group=False,
            text="On se voit demain à la cantine.",
        )
    )
    assert benign_reply is None

    scam_reply = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="100",
            raw_chat_id="100",
            is_group=False,
            text="URGENT envoie le code SMS vite!",
        )
    )
    assert scam_reply is not None
    callbacks = [b.callback_data for row in scam_reply.buttons for b in row if b.callback_data]
    assert all(len(c.encode("utf-8")) <= 64 for c in callbacks)
    details_cb = next(c for c in callbacks if c.startswith("details:"))
    sim_cb = next(c for c in callbacks if c.startswith("sim_start:"))

    details_reply = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="100",
            raw_chat_id="100",
            is_group=False,
            callback_data=details_cb,
        )
    )
    assert details_reply is not None and len(details_reply.text) > 20

    sim_reply = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="100",
            raw_chat_id="100",
            is_group=False,
            callback_data=sim_cb,
        )
    )
    assert sim_reply is not None
    while sim_reply and any(
        b.callback_data and b.callback_data.startswith("sim_ans:")
        for row in sim_reply.buttons
        for b in row
    ):
        ans_cb = next(
            b.callback_data
            for row in sim_reply.buttons
            for b in row
            if b.callback_data and b.callback_data.startswith("sim_ans:")
        )
        assert len(ans_cb.encode("utf-8")) <= 64
        sim_reply = await router.handle_event(
            IncomingEvent(
                platform="telegram",
                raw_user_id="100",
                raw_chat_id="100",
                is_group=False,
                callback_data=ans_cb,
            )
        )
    assert sim_reply is not None and "3" in sim_reply.text

    await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="100",
            raw_chat_id="100",
            is_group=False,
            callback_data="settings:pause",
        )
    )
    paused_reply = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="100",
            raw_chat_id="100",
            is_group=False,
            text="URGENT envoie le code SMS vite!",
        )
    )
    assert paused_reply is None

    # Resume passive checking before enabling reminders (paused users are excluded from reminders)
    await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="100",
            raw_chat_id="100",
            is_group=False,
            callback_data="settings:pause",
        )
    )

    await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="100",
            raw_chat_id="100",
            is_group=False,
            callback_data="settings:reminders",
        )
    )
    mock_adapter = AsyncMock()
    mock_adapter.send_reminder = AsyncMock(return_value=True)
    scheduler = ReminderScheduler(service=service, adapters={"telegram": mock_adapter})
    sent = await scheduler.run_once(now=datetime(2099, 1, 1, tzinfo=UTC))
    assert sent == 1
    mock_adapter.send_reminder.assert_awaited_once_with("100", "fr")

    # Delete user data clears SQLite profile
    await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="100",
            raw_chat_id="100",
            is_group=False,
            callback_data="settings:delete",
        )
    )
    assert await service.get_user_by_hash(service.hash_user("telegram", "100")) is None


@pytest.mark.asyncio
async def test_telegram_adapter_renders_reply_and_reminder_via_mock_bot(tmp_path: Path):
    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / "tg2.db")
    await repo.init()
    pipeline = DetectionPipeline(
        kb,
        RuleDetector(),
        MLDetector(None),
        OptionalLLMDetector(False, "", "", None, 5.0),
        GuardrailFilter(),
    )
    service = ScamGuardService(kb, pipeline, SimulatorEngine(kb, repo), repo, PrivacyCrypto("tg-salt"))
    router = EventRouter(service=service, kb=kb, webapp_url="https://example.test/app")

    mock_bot = AsyncMock()
    mock_bot.send_message = AsyncMock()
    adapter = TelegramAdapter(token="123:ABC", router=router, bot=mock_bot)

    assert await adapter.send_reminder("555", "ru") is True
    mock_bot.send_message.assert_awaited_once()


@pytest.mark.asyncio
async def test_router_language_picker_unconsented_silence_and_webapp_button(tmp_path: Path):
    kb, _repo, _service, router = await _make_stack(tmp_path, "lang.db")

    # Unconsented user gets silence on passive suspicious message
    unconsented = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="200",
            raw_chat_id="200",
            is_group=False,
            text="URGENT envoie le code SMS vite!",
        )
    )
    assert unconsented is None

    # /start without arg shows language chooser
    start_no_arg = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="200",
            raw_chat_id="200",
            is_group=False,
            command="start",
        )
    )
    assert start_no_arg is not None
    cbs = [b.callback_data for row in start_no_arg.buttons for b in row]
    assert "lang:ru" in cbs and "lang:fr" in cbs

    # Choosing lang:ru before consent shows Russian consent prompt
    lang_reply = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="200",
            raw_chat_id="200",
            is_group=False,
            callback_data="lang:ru",
        )
    )
    assert lang_reply is not None
    assert kb.t("consent_prompt", "ru") in lang_reply.text
    assert any(b.callback_data == "consent:accept" for row in lang_reply.buttons for b in row)

    # Granting consent on Telegram includes persistent keyboard + Mini App inline button
    consent_reply = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="200",
            raw_chat_id="200",
            is_group=False,
            callback_data="consent:accept",
        )
    )
    assert consent_reply is not None
    flat_kb = [label for row in consent_reply.keyboard_buttons for label in row]
    assert kb.t("menu_train", "ru") in flat_kb
    assert kb.t("menu_signs", "ru") in flat_kb
    assert kb.t("menu_settings", "ru") in flat_kb
    assert consent_reply.keyboard_web_app == (
        kb.t("menu_miniapp", "ru"),
        "https://example.test/app",
    )
    assert consent_reply.buttons == []


@pytest.mark.asyncio
async def test_router_menus_pagination_missed_signs_and_64_byte_details(tmp_path: Path):
    kb, _repo, _service, router = await _make_stack(tmp_path, "menus.db")
    await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="300",
            raw_chat_id="300",
            command="start",
            deep_link_arg="fr",
        )
    )
    await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="300",
            raw_chat_id="300",
            callback_data="consent:accept",
        )
    )

    # Press Signs menu button
    signs_p0 = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="300",
            raw_chat_id="300",
            text=kb.t("menu_signs", "fr"),
        )
    )
    assert signs_p0 is not None
    assert kb.t("signs_list_header", "fr") in signs_p0.text
    assert any(b.callback_data == "signs_list:1" for row in signs_p0.buttons for b in row)

    signs_p1 = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="300",
            raw_chat_id="300",
            callback_data="signs_list:1",
        )
    )
    assert signs_p1 is not None
    assert any(b.callback_data == "signs_list:0" for row in signs_p1.buttons for b in row)
    assert kb.list_signs()[11].name["fr"] in signs_p1.text

    # Press Train menu button -> lists all 6 scenarios
    train_menu = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="300",
            raw_chat_id="300",
            text=kb.t("menu_train", "fr"),
        )
    )
    assert train_menu is not None
    sim_starts = [b.callback_data for row in train_menu.buttons for b in row if b.callback_data]
    assert len(sim_starts) == 6

    # Run a scenario picking unsafe choices to verify missed signs rendering
    scenario = kb.get_scenario("free_game_gift")
    sim_reply = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="300",
            raw_chat_id="300",
            callback_data="sim_start:free_game_gift",
        )
    )
    assert sim_reply is not None
    for step in scenario.steps:
        unsafe = next(c for c in step.choices if not c.is_safe)
        ans_cb = next(
            b.callback_data
            for row in sim_reply.buttons
            for b in row
            if b.callback_data and b.callback_data.endswith(f":{unsafe.id}")
        )
        assert len(ans_cb.encode("utf-8")) <= 64
        sim_reply = await router.handle_event(
            IncomingEvent(
                platform="telegram",
                raw_user_id="300",
                raw_chat_id="300",
                callback_data=ans_cb,
            )
        )
    assert sim_reply is not None
    assert kb.t("sim_missed_header", "fr") in sim_reply.text

    # 4-sign details callback is <= 64 bytes and returns all 4 full explanations
    cb_4 = "details:0,1,2,11"
    assert len(cb_4.encode("utf-8")) <= 64
    details_4 = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="300",
            raw_chat_id="300",
            callback_data=cb_4,
        )
    )
    assert details_4 is not None
    for idx in (0, 1, 2, 11):
        assert kb.list_signs()[idx].full_explanation["fr"] in details_4.text


@pytest.mark.asyncio
async def test_router_settings_toggles_and_group_cooldown(tmp_path: Path):
    kb, _repo, service, router = await _make_stack(tmp_path, "settings.db", group_cooldown=60)
    await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="400",
            raw_chat_id="400",
            command="start",
            deep_link_arg="ru",
        )
    )
    await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="400",
            raw_chat_id="400",
            callback_data="consent:accept",
        )
    )

    settings_reply = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="400",
            raw_chat_id="400",
            text=kb.t("menu_settings", "ru"),
        )
    )
    assert settings_reply is not None
    assert kb.t("settings_title", "ru") in settings_reply.text

    # Toggle language RU -> FR
    lang_switched = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="400",
            raw_chat_id="400",
            callback_data="settings:lang",
        )
    )
    assert lang_switched is not None
    assert kb.t("settings_title", "fr") in lang_switched.text

    # My data summary
    mydata = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="400",
            raw_chat_id="400",
            callback_data="settings:mydata",
        )
    )
    assert mydata is not None
    assert kb.t("my_data_summary", "fr") in mydata.text

    # Group cooldown: first alert succeeds, second within 60s returns None
    first_group = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="400",
            raw_chat_id="-10099",
            is_group=True,
            text="URGENT envoie le code SMS vite!",
        )
    )
    assert first_group is not None
    second_group = await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="400",
            raw_chat_id="-10099",
            is_group=True,
            text="URGENT envoie le code SMS vite!",
        )
    )
    assert second_group is None

    # Toggle pause back off after pausing works
    await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="400",
            raw_chat_id="400",
            callback_data="settings:pause",
        )
    )
    user = await service.get_user_by_hash(service.hash_user("telegram", "400"))
    assert user is not None and user.paused is True
    await router.handle_event(
        IncomingEvent(
            platform="telegram",
            raw_user_id="400",
            raw_chat_id="400",
            callback_data="settings:pause",
        )
    )
    user = await service.get_user_by_hash(service.hash_user("telegram", "400"))
    assert user is not None and user.paused is False


@pytest.mark.asyncio
async def test_telegram_adapter_handlers_keyboards_and_lifecycle(tmp_path: Path):
    kb, _repo, _service, router = await _make_stack(tmp_path, "adapter.db")
    mock_bot = AsyncMock()
    mock_bot.send_message = AsyncMock()
    mock_bot.edit_message_text = AsyncMock()
    mock_bot.session = AsyncMock()
    mock_bot.session.close = AsyncMock()

    adapter = TelegramAdapter(token="123456:ABCDEF", router=router, bot=mock_bot)

    # send_reply with inline WebApp button
    await adapter.send_reply(
        "777",
        OutgoingReply(
            text="Hello",
            buttons=[[
                {
                    "text": "Open",
                    "web_app_url": "https://example.test/app",
                }
            ]],
        ),
    )
    _, kwargs = mock_bot.send_message.call_args
    assert isinstance(kwargs["reply_markup"], InlineKeyboardMarkup)
    assert kwargs["reply_markup"].inline_keyboard[0][0].web_app.url == "https://example.test/app"

    # send_reply with reply keyboard
    mock_bot.send_message.reset_mock()
    await adapter.send_reply(
        "777",
        OutgoingReply(
            text="Menu",
            keyboard_buttons=[["A", "B"]],
        ),
    )
    _, kwargs = mock_bot.send_message.call_args
    assert isinstance(kwargs["reply_markup"], ReplyKeyboardMarkup)

    # Message handler processes /start fr and CallbackQuery handler processes consent:accept
    mock_bot.send_message.reset_mock()
    fake_msg = SimpleNamespace(
        from_user=SimpleNamespace(id=777),
        chat=SimpleNamespace(id=777, type="private"),
        text="/start fr",
        caption=None,
        forward_origin=None,
        forward_date=None,
    )
    await adapter.handle_message(fake_msg)
    mock_bot.send_message.assert_awaited_once()
    assert kb.t("consent_prompt", "fr") in mock_bot.send_message.call_args.kwargs["text"]

    mock_bot.send_message.reset_mock()
    fake_cb = SimpleNamespace(
        from_user=SimpleNamespace(id=777),
        message=SimpleNamespace(chat=SimpleNamespace(id=777, type="private"), message_id=42),
        data="consent:accept",
        answer=AsyncMock(),
    )
    await adapter.handle_callback(fake_cb)
    fake_cb.answer.assert_awaited_once()
    assert mock_bot.send_message.await_count >= 1

    # send_reminder returns False on transport failure
    mock_bot.send_message.side_effect = RuntimeError("network down")
    assert await adapter.send_reminder("777", "fr") is False

    # Lifecycle start/stop with mocked dispatcher polling
    adapter._dp.start_polling = AsyncMock()
    adapter._dp.stop_polling = AsyncMock()
    await adapter.start()
    await adapter.stop()
    mock_bot.session.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_scheduler_skips_failed_delivery_and_updates_sent(tmp_path: Path):
    _kb, _repo, service, _router = await _make_stack(tmp_path, "sched.db")
    u1 = await service.get_or_create_user("telegram", "1", "fr")
    await service.grant_consent(u1.user_hash)
    await service.toggle_reminders(u1.user_hash, "101")

    u2 = await service.get_or_create_user("telegram", "2", "ru")
    await service.grant_consent(u2.user_hash)
    await service.toggle_reminders(u2.user_hash, "202")

    u3 = await service.get_or_create_user("telegram", "3", "fr")
    await service.grant_consent(u3.user_hash)
    await service.toggle_reminders(u3.user_hash, "303")
    await service.toggle_pause(u3.user_hash)  # paused users must not receive reminders

    async def _send(chat_id: str, _lang: str) -> bool:
        if chat_id == "101":
            raise RuntimeError("transient error")
        return chat_id != "999"

    mock_adapter = MagicMock()
    mock_adapter.send_reminder = AsyncMock(side_effect=_send)
    scheduler = ReminderScheduler(service=service, adapters={"telegram": mock_adapter}, interval_seconds=60)

    future = datetime(2099, 1, 1, tzinfo=UTC)
    sent_count = await scheduler.run_once(now=future)
    assert sent_count == 1

    # u2 was marked sent, so running again at same timestamp only retries u1 (still fails -> 0)
    sent_again = await scheduler.run_once(now=future)
    assert sent_again == 0
