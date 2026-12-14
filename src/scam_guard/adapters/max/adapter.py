from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any, cast

import httpx

from scam_guard.adapters.base import IncomingEvent, InlineButton, OutgoingReply
from scam_guard.adapters.max.client import MaxBotClient
from scam_guard.adapters.router import EventRouter
from scam_guard.core.schemas import Language

logger = logging.getLogger("scam_guard.max")


def _parse_text_or_command(raw_text: str) -> tuple[str | None, str | None, str | None]:
    if raw_text.startswith("/"):
        parts = raw_text.split(maxsplit=1)
        command = parts[0][1:].split("@", 1)[0].lower()
        deep_link_arg = parts[1].strip() if len(parts) > 1 and parts[1].strip() else None
        return command, deep_link_arg, None
    return None, None, raw_text


class MaxAdapter:
    """MAX messenger transport adapter implementing MessengerAdapter over EventRouter."""

    def __init__(
        self,
        token: str,
        base_url: str,
        router: EventRouter,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._router = router
        self._client = MaxBotClient(token=token, base_url=base_url, transport=transport)
        self._polling_task: asyncio.Task[None] | None = None
        self._running = False
        self._menu_labels: set[str] = {
            self._router.kb.t(key, cast(Language, lang))
            for lang in ("fr", "ru")
            for key in ("menu_train", "menu_signs", "menu_settings")
        }

    async def start(self) -> None:
        """Start background long-polling for MAX updates."""
        if self._polling_task is None or self._polling_task.done():
            self._running = True
            self._polling_task = asyncio.create_task(self._poll_loop())

    async def stop(self) -> None:
        """Stop background polling cleanly and close the MAX HTTP client."""
        self._running = False
        if self._polling_task is not None:
            if not self._polling_task.done():
                self._polling_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._polling_task
            self._polling_task = None
        await self._client.aclose()

    async def send_reply(self, raw_chat_id: str, reply: OutgoingReply) -> None:
        """Render and send an OutgoingReply to a MAX chat."""
        buttons: list[list[InlineButton]] = list(reply.buttons)
        if not buttons and reply.keyboard_buttons:
            buttons = [
                [InlineButton(text=label, callback_data=label) for label in row]
                for row in reply.keyboard_buttons
            ]
            if reply.keyboard_web_app is not None:
                text, url = reply.keyboard_web_app
                buttons.append([InlineButton(text=text, web_app_url=url)])
        await self._client.send_message(
            chat_id=raw_chat_id,
            text=reply.text,
            buttons=buttons or None,
        )

    async def send_reminder(self, raw_chat_id: str, lang: Language) -> bool:
        """Send a localized weekly training reminder; return False on HTTP failure."""
        text = self._router.kb.t("reminder_message", lang)
        try:
            await self._client.send_message(chat_id=raw_chat_id, text=text)
            return True
        except httpx.HTTPError:
            logger.warning("max_send_reminder_failed")
            return False

    async def process_update(self, raw_update: dict[str, Any]) -> None:
        """Parse a raw MAX update, route via EventRouter, and deliver any reply."""
        event = self._update_to_event(raw_update)
        if event is None:
            return
        reply = await self._router.handle_event(event)
        if reply is not None:
            await self.send_reply(event.raw_chat_id, reply)

    async def _poll_loop(self) -> None:
        marker: int | None = None
        error_backoff = 1.0
        while self._running:
            try:
                updates, next_marker = await self._client.get_updates(marker=marker)
                if next_marker is not None:
                    marker = next_marker
                for update in updates:
                    await self.process_update(update)
                error_backoff = 1.0
                if not updates:
                    await asyncio.sleep(0.5)
            except asyncio.CancelledError:
                raise
            except httpx.HTTPError:
                logger.warning("max_polling_http_error")
                await asyncio.sleep(error_backoff)
                error_backoff = min(error_backoff * 2, 30.0)
            except (ValueError, KeyError, TypeError):
                logger.warning("max_polling_update_error")
                await asyncio.sleep(error_backoff)
                error_backoff = min(error_backoff * 2, 30.0)

    def _update_to_event(self, raw_update: dict[str, Any]) -> IncomingEvent | None:
        update_type = raw_update.get("update_type")
        if update_type == "message_created":
            msg = raw_update.get("message") or {}
            sender = msg.get("sender") or {}
            recipient = msg.get("recipient") or {}
            body = msg.get("body") or {}

            user_id = sender.get("user_id")
            chat_id = recipient.get("chat_id")
            raw_text = body.get("text")
            if user_id is None or chat_id is None or not raw_text:
                return None

            command, deep_link_arg, event_text = _parse_text_or_command(str(raw_text))
            link = msg.get("link") or {}
            return IncomingEvent(
                platform="max",
                raw_user_id=str(user_id),
                raw_chat_id=str(chat_id),
                is_group=recipient.get("chat_type") == "chat",
                text=event_text,
                command=command,
                deep_link_arg=deep_link_arg,
                is_forwarded=link.get("type") == "forward",
            )

        if update_type == "message_callback":
            cb = raw_update.get("callback") or {}
            user = cb.get("user") or {}
            user_id = user.get("user_id")
            payload = cb.get("payload")
            msg = raw_update.get("message") or {}
            recipient = msg.get("recipient") or {}
            chat_id = recipient.get("chat_id")
            if chat_id is None:
                chat_id = user_id
            if user_id is None or chat_id is None or payload is None:
                return None

            payload_str = str(payload)
            is_group = recipient.get("chat_type") == "chat"
            if payload_str in self._menu_labels and not is_group:
                return IncomingEvent(
                    platform="max",
                    raw_user_id=str(user_id),
                    raw_chat_id=str(chat_id),
                    is_group=False,
                    text=payload_str,
                )

            return IncomingEvent(
                platform="max",
                raw_user_id=str(user_id),
                raw_chat_id=str(chat_id),
                is_group=is_group,
                callback_data=payload_str,
            )

        return None
