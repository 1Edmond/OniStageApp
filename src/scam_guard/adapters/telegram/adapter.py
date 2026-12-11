from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any

from aiogram import Bot, Dispatcher
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest
from aiogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    Message,
    ReplyKeyboardMarkup,
    WebAppInfo,
)

from scam_guard.adapters.base import IncomingEvent, OutgoingReply
from scam_guard.adapters.router import EventRouter
from scam_guard.core.schemas import Language

logger = logging.getLogger("scam_guard.telegram")


def _normalize_chat_id(raw_chat_id: str) -> int | str:
    stripped = raw_chat_id.strip()
    if stripped.lstrip("-").isdigit():
        return int(stripped)
    return raw_chat_id


def _build_inline_markup(reply: OutgoingReply) -> InlineKeyboardMarkup | None:
    if not reply.buttons:
        return None
    rows: list[list[InlineKeyboardButton]] = []
    for row in reply.buttons:
        btn_row: list[InlineKeyboardButton] = []
        for btn in row:
            if btn.web_app_url:
                btn_row.append(
                    InlineKeyboardButton(
                        text=btn.text,
                        web_app=WebAppInfo(url=btn.web_app_url),
                    )
                )
            else:
                btn_row.append(
                    InlineKeyboardButton(
                        text=btn.text,
                        callback_data=btn.callback_data,
                    )
                )
        rows.append(btn_row)
    return InlineKeyboardMarkup(inline_keyboard=rows)


def _build_reply_keyboard(reply: OutgoingReply) -> ReplyKeyboardMarkup | None:
    if not reply.keyboard_buttons:
        return None
    keyboard = [
        [KeyboardButton(text=label) for label in row]
        for row in reply.keyboard_buttons
    ]
    return ReplyKeyboardMarkup(keyboard=keyboard, resize_keyboard=True)


class TelegramAdapter:
    """aiogram v3 transport adapter translating Telegram updates to EventRouter events."""

    def __init__(self, token: str, router: EventRouter, bot: Bot | None = None) -> None:
        self._token = token
        self._router = router
        self._bot = bot if bot is not None else Bot(token=token)
        self._dp = Dispatcher()
        self._polling_task: asyncio.Task[Any] | None = None

        self._dp.message.register(self.handle_message)
        self._dp.callback_query.register(self.handle_callback)

    async def start(self) -> None:
        """Start aiogram long-polling in a background task."""
        if self._polling_task is None or self._polling_task.done():
            self._polling_task = asyncio.create_task(
                self._dp.start_polling(self._bot, handle_signals=False)
            )

    async def stop(self) -> None:
        """Stop polling cleanly and close the bot HTTP session."""
        if self._polling_task is not None:
            with contextlib.suppress(Exception):
                await self._dp.stop_polling()
            if not self._polling_task.done():
                self._polling_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await self._polling_task
            self._polling_task = None

        session = getattr(self._bot, "session", None)
        if session is not None:
            await session.close()

    async def send_reply(self, raw_chat_id: str, reply: OutgoingReply) -> None:
        """Render an OutgoingReply to Telegram inline and/or reply keyboards."""
        chat_id = _normalize_chat_id(raw_chat_id)
        inline_markup = _build_inline_markup(reply)
        reply_keyboard = _build_reply_keyboard(reply)

        if reply_keyboard is not None and inline_markup is not None:
            await self._bot.send_message(
                chat_id=chat_id,
                text=reply.text,
                reply_markup=reply_keyboard,
                parse_mode=reply.parse_mode,
            )
            await self._bot.send_message(
                chat_id=chat_id,
                text=reply.buttons[0][0].text,
                reply_markup=inline_markup,
            )
            return

        markup = inline_markup if inline_markup is not None else reply_keyboard
        await self._bot.send_message(
            chat_id=chat_id,
            text=reply.text,
            reply_markup=markup,
            parse_mode=reply.parse_mode,
        )

    async def send_reminder(self, raw_chat_id: str, lang: Language) -> bool:
        """Send a localized weekly training reminder; return False if delivery fails."""
        text = self._router.kb.t("reminder_message", lang)
        try:
            await self._bot.send_message(chat_id=_normalize_chat_id(raw_chat_id), text=text)
            return True
        except (TelegramAPIError, OSError, TimeoutError, RuntimeError, ValueError):
            logger.warning("telegram_send_reminder_failed")
            return False

    async def handle_message(self, message: Message) -> None:
        """Translate an incoming aiogram Message to IncomingEvent and send reply if any."""
        event = self._message_to_event(message)
        if event is None:
            return
        reply = await self._router.handle_event(event)
        if reply is not None:
            await self.send_reply(event.raw_chat_id, reply)

    async def handle_callback(self, callback: CallbackQuery) -> None:
        """Translate an incoming CallbackQuery to IncomingEvent and update/send reply."""
        await callback.answer()
        event = self._callback_to_event(callback)
        if event is None:
            return
        reply = await self._router.handle_event(event)
        if reply is None:
            return

        if reply.edit_message and callback.message is not None and not reply.keyboard_buttons:
            inline_markup = _build_inline_markup(reply)
            try:
                await self._bot.edit_message_text(
                    chat_id=_normalize_chat_id(event.raw_chat_id),
                    message_id=callback.message.message_id,
                    text=reply.text,
                    reply_markup=inline_markup,
                    parse_mode=reply.parse_mode,
                )
                return
            except TelegramBadRequest:
                logger.debug("telegram_edit_fallback_to_send")

        await self.send_reply(event.raw_chat_id, reply)

    @staticmethod
    def _message_to_event(message: Message) -> IncomingEvent | None:
        if message.from_user is None:
            return None
        raw_text = message.text or message.caption
        if not raw_text:
            return None

        command: str | None = None
        deep_link_arg: str | None = None
        event_text: str | None = raw_text

        if raw_text.startswith("/"):
            parts = raw_text.split(maxsplit=1)
            command = parts[0][1:].split("@", 1)[0].lower()
            deep_link_arg = parts[1].strip() if len(parts) > 1 and parts[1].strip() else None
            event_text = None

        is_group = message.chat.type in ("group", "supergroup")
        is_forwarded = bool(
            getattr(message, "forward_origin", None) or getattr(message, "forward_date", None)
        )
        return IncomingEvent(
            platform="telegram",
            raw_user_id=str(message.from_user.id),
            raw_chat_id=str(message.chat.id),
            is_group=is_group,
            text=event_text,
            command=command,
            deep_link_arg=deep_link_arg,
            is_forwarded=is_forwarded,
        )

    @staticmethod
    def _callback_to_event(callback: CallbackQuery) -> IncomingEvent | None:
        if callback.from_user is None or callback.data is None:
            return None
        msg = callback.message
        raw_chat_id = str(msg.chat.id) if msg is not None else str(callback.from_user.id)
        is_group = msg.chat.type in ("group", "supergroup") if msg is not None else False
        return IncomingEvent(
            platform="telegram",
            raw_user_id=str(callback.from_user.id),
            raw_chat_id=raw_chat_id,
            is_group=is_group,
            callback_data=callback.data,
        )
