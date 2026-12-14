from __future__ import annotations

from typing import Literal, Protocol

from pydantic import BaseModel, Field

from scam_guard.core.schemas import Language


class InlineButton(BaseModel):
    """Platform-agnostic inline action button attached to a message."""

    text: str
    callback_data: str | None = None
    web_app_url: str | None = None


class IncomingEvent(BaseModel):
    """Normalized incoming user interaction from any messenger adapter."""

    platform: Literal["telegram", "max"]
    raw_user_id: str
    raw_chat_id: str
    is_group: bool = False
    text: str | None = None
    callback_data: str | None = None
    command: str | None = None
    deep_link_arg: str | None = None
    is_forwarded: bool = False


class OutgoingReply(BaseModel):
    """Normalized reply payload rendered by a messenger adapter."""

    text: str
    buttons: list[list[InlineButton]] = Field(default_factory=list)
    keyboard_buttons: list[list[str]] = Field(default_factory=list)
    keyboard_web_app: tuple[str, str] | None = None
    parse_mode: str | None = None
    edit_message: bool = False


class MessengerAdapter(Protocol):
    """Contract implemented by messenger transports (Telegram, MAX)."""

    async def start(self) -> None:
        """Start receiving updates."""

    async def stop(self) -> None:
        """Gracefully stop receiving updates and release resources."""

    async def send_reply(self, raw_chat_id: str, reply: OutgoingReply) -> None:
        """Render and deliver an OutgoingReply to a target chat."""

    async def send_reminder(self, raw_chat_id: str, lang: Language) -> bool:
        """Send a localized weekly training reminder and return delivery success."""
