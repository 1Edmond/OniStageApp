from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from scam_guard.adapters.base import InlineButton, OutgoingReply
from scam_guard.adapters.max.adapter import MaxAdapter
from scam_guard.adapters.max.client import MaxBotClient
from scam_guard.adapters.router import EventRouter
from scam_guard.adapters.storage.sqlite_repo import SQLiteRepository
from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.llm import OptionalLLMDetector
from scam_guard.core.detection.ml_model import MLDetector
from scam_guard.core.detection.pipeline import DetectionPipeline
from scam_guard.core.detection.rules import RuleDetector
from scam_guard.core.knowledge.loader import load_knowledge_base
from scam_guard.core.privacy.crypto import PrivacyCrypto
from scam_guard.core.service import ScamGuardService
from scam_guard.core.simulator.engine import SimulatorEngine


async def _build_router(tmp_path: Path, db_name: str = "max.db") -> EventRouter:
    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / db_name)
    await repo.init()
    crypto = PrivacyCrypto("max-salt")
    pipeline = DetectionPipeline(
        kb,
        RuleDetector(),
        MLDetector(None),
        OptionalLLMDetector(False, "", "", None, 5.0),
        GuardrailFilter(),
    )
    service = ScamGuardService(kb, pipeline, SimulatorEngine(kb, repo), repo, crypto)
    return EventRouter(service=service, kb=kb)


@pytest.mark.asyncio
async def test_max_adapter_routes_updates_and_stays_silent_on_benign(tmp_path: Path) -> None:
    posted: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path.endswith("/messages"):
            posted.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"message": {"body": {"mid": "m1"}}})
        return httpx.Response(200, json={"updates": []})

    router = await _build_router(tmp_path)
    adapter = MaxAdapter(
        token="max-test-token",
        base_url="https://platform-api.max.ru",
        router=router,
        transport=httpx.MockTransport(handler),
    )

    await adapter.process_update(
        {
            "update_type": "message_created",
            "message": {
                "sender": {"user_id": 77},
                "recipient": {"chat_id": 88},
                "body": {"text": "/start ru"},
            },
        }
    )
    await adapter.process_update(
        {
            "update_type": "message_callback",
            "callback": {"user": {"user_id": 77}, "payload": "consent:accept"},
            "message": {"recipient": {"chat_id": 88}},
        }
    )
    count_before_benign = len(posted)

    await adapter.process_update(
        {
            "update_type": "message_created",
            "message": {
                "sender": {"user_id": 77},
                "recipient": {"chat_id": 88},
                "body": {"text": "Привет, увидимся на уроке!"},
            },
        }
    )
    assert len(posted) == count_before_benign

    assert await adapter.send_reminder("88", "ru") is True
    assert len(posted) == count_before_benign + 1
    await adapter.stop()


@pytest.mark.asyncio
async def test_max_adapter_scam_message_sends_alert_with_inline_callbacks(tmp_path: Path) -> None:
    posted: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path.endswith("/messages"):
            posted.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"message": {"body": {"mid": "m2"}}})
        return httpx.Response(200, json={"updates": []})

    router = await _build_router(tmp_path, db_name="max_scam.db")
    adapter = MaxAdapter(
        token="max-test-token",
        base_url="https://platform-api.max.ru",
        router=router,
        transport=httpx.MockTransport(handler),
    )

    await adapter.process_update(
        {
            "update_type": "message_created",
            "message": {
                "sender": {"user_id": 91},
                "recipient": {"chat_id": 99},
                "body": {"text": "/start fr"},
            },
        }
    )
    await adapter.process_update(
        {
            "update_type": "message_callback",
            "callback": {"user": {"user_id": 91}, "payload": "consent:accept"},
            "message": {"recipient": {"chat_id": 99}},
        }
    )
    posted.clear()

    await adapter.process_update(
        {
            "update_type": "message_created",
            "message": {
                "sender": {"user_id": 91},
                "recipient": {"chat_id": 99, "chat_type": "dialog"},
                "link": {"type": "forward"},
                "body": {
                    "text": (
                        "URGENT ! Envoie-moi le code SMS tout de suite "
                        "sinon ton compte est bloqué, ne le dis à personne."
                    )
                },
            },
        }
    )

    assert len(posted) == 1
    payload = posted[0]
    assert "c'est une arnaque" not in payload["text"].lower()
    attachments = payload.get("attachments", [])
    assert len(attachments) == 1
    assert attachments[0]["type"] == "inline_keyboard"
    buttons = attachments[0]["payload"]["buttons"]
    callbacks = [btn for row in buttons for btn in row]
    assert all(btn["type"] == "callback" for btn in callbacks)
    assert any(btn["payload"].startswith("details:") for btn in callbacks)
    assert any(btn["payload"].startswith("sim_start:") for btn in callbacks)
    await adapter.stop()


@pytest.mark.asyncio
async def test_max_adapter_send_reminder_returns_false_on_http_500(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "internal"})

    router = await _build_router(tmp_path, db_name="max_err.db")
    adapter = MaxAdapter(
        token="max-test-token",
        base_url="https://platform-api.max.ru",
        router=router,
        transport=httpx.MockTransport(handler),
    )

    assert await adapter.send_reminder("88", "fr") is False
    await adapter.stop()


@pytest.mark.asyncio
async def test_max_client_get_updates_and_send_link_button() -> None:
    seen_requests: list[tuple[str, str, dict | None, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        seen_requests.append(
            (
                request.method,
                str(request.url),
                body,
                request.headers.get("Authorization"),
            )
        )
        if request.method == "GET":
            return httpx.Response(200, json={"updates": [{"update_type": "noop"}], "marker": 42})
        return httpx.Response(200, json={"message": {"body": {"mid": "m3"}}})

    client = MaxBotClient(
        token="secret-token",
        base_url="https://platform-api.max.ru/",
        transport=httpx.MockTransport(handler),
    )

    updates, marker = await client.get_updates(marker=10)
    assert updates == [{"update_type": "noop"}]
    assert marker == 42

    await client.send_message(
        "12345",
        "Open app",
        buttons=[[InlineButton(text="Open", web_app_url="https://example.com/app")]],
    )
    await client.aclose()

    assert seen_requests[0][0] == "GET"
    assert "marker=10" in seen_requests[0][1]
    assert seen_requests[0][3] == "secret-token"

    assert seen_requests[1][0] == "POST"
    assert "chat_id=12345" in seen_requests[1][1]
    sent_body = seen_requests[1][2]
    assert sent_body is not None
    assert sent_body["attachments"][0]["payload"]["buttons"][0][0] == {
        "type": "link",
        "text": "Open",
        "url": "https://example.com/app",
    }


@pytest.mark.asyncio
async def test_max_adapter_polling_and_keyboard_fallback(tmp_path: Path) -> None:
    calls = 0
    posted: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        if request.method == "GET" and request.url.path.endswith("/updates"):
            calls += 1
            if calls == 1:
                return httpx.Response(502, text="bad gateway")
            if calls == 2:
                return httpx.Response(
                    200,
                    json={
                        "updates": [
                            {
                                "update_type": "message_created",
                                "message": {
                                    "sender": {"user_id": 5},
                                    "recipient": {"chat_id": 6, "chat_type": "chat"},
                                    "body": {"text": "/start"},
                                },
                            }
                        ],
                        "marker": 99,
                    },
                )
            return httpx.Response(200, json={"updates": [], "marker": 99})

        if request.method == "POST" and request.url.path.endswith("/messages"):
            posted.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    router = await _build_router(tmp_path, db_name="max_poll.db")
    adapter = MaxAdapter(
        token="max-test-token",
        base_url="https://platform-api.max.ru",
        router=router,
        transport=httpx.MockTransport(handler),
    )

    await adapter.start()
    for _ in range(40):
        if posted:
            break
        await asyncio.sleep(0.05)

    assert len(posted) == 1
    await adapter.send_reply("6", OutgoingReply(text="Menu", keyboard_buttons=[["A", "B"]]))
    assert len(posted) == 2
    assert posted[1]["attachments"][0]["payload"]["buttons"][0][0]["type"] == "callback"
    await adapter.stop()


@pytest.mark.asyncio
async def test_max_adapter_main_menu_callback_routes_to_scenarios_and_signs(
    tmp_path: Path,
) -> None:
    posted: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path.endswith("/messages"):
            posted.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"message": {"body": {"mid": "m4"}}})
        return httpx.Response(200, json={"updates": []})

    router = await _build_router(tmp_path, db_name="max_menu.db")
    adapter = MaxAdapter(
        token="max-test-token",
        base_url="https://platform-api.max.ru",
        router=router,
        transport=httpx.MockTransport(handler),
    )

    await adapter.process_update(
        {
            "update_type": "message_created",
            "message": {
                "sender": {"user_id": 101},
                "recipient": {"chat_id": 202},
                "body": {"text": "/start ru"},
            },
        }
    )
    await adapter.process_update(
        {
            "update_type": "message_callback",
            "callback": {"user": {"user_id": 101}, "payload": "consent:accept"},
            "message": {"recipient": {"chat_id": 202}},
        }
    )

    menu_buttons = posted[-1]["attachments"][0]["payload"]["buttons"]
    menu_payloads = [btn["payload"] for row in menu_buttons for btn in row]
    train_label = router.kb.t("menu_train", "ru")
    signs_label = router.kb.t("menu_signs", "ru")
    assert train_label in menu_payloads
    assert signs_label in menu_payloads

    posted.clear()
    await adapter.process_update(
        {
            "update_type": "message_callback",
            "callback": {"user": {"user_id": 101}, "payload": train_label},
            "message": {"recipient": {"chat_id": 202}},
        }
    )
    assert len(posted) == 1
    assert router.kb.t("sim_choose_scenario", "ru") in posted[0]["text"]
    sim_buttons = [
        btn
        for row in posted[0]["attachments"][0]["payload"]["buttons"]
        for btn in row
    ]
    assert any(btn["payload"].startswith("sim_start:") for btn in sim_buttons)

    posted.clear()
    await adapter.process_update(
        {
            "update_type": "message_callback",
            "callback": {"user": {"user_id": 101}, "payload": signs_label},
            "message": {"recipient": {"chat_id": 202}},
        }
    )
    assert len(posted) == 1
    assert router.kb.t("signs_list_header", "ru") in posted[0]["text"]
    await adapter.stop()


@pytest.mark.asyncio
async def test_max_adapter_stays_silent_before_consent(tmp_path: Path) -> None:
    posted: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path.endswith("/messages"):
            posted.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"updates": []})

    router = await _build_router(tmp_path, db_name="max_preconsent.db")
    adapter = MaxAdapter(
        token="max-test-token",
        base_url="https://platform-api.max.ru",
        router=router,
        transport=httpx.MockTransport(handler),
    )

    await adapter.process_update(
        {
            "update_type": "message_created",
            "message": {
                "sender": {"user_id": 303},
                "recipient": {"chat_id": 404},
                "body": {"text": "Срочно пришли код из СМС, аккаунт заблокируют!"},
            },
        }
    )
    assert posted == []
    await adapter.stop()
