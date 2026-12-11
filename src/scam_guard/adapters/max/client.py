from __future__ import annotations

from typing import Any

import httpx

from scam_guard.adapters.base import InlineButton


def _normalize_chat_id(chat_id: str) -> int | str:
    stripped = chat_id.strip()
    if stripped.lstrip("-").isdigit():
        return int(stripped)
    return chat_id


def _build_inline_keyboard_attachment(
    buttons: list[list[InlineButton]],
) -> dict[str, Any] | None:
    rows: list[list[dict[str, str]]] = []
    for row in buttons:
        btn_row: list[dict[str, str]] = []
        for btn in row:
            if btn.web_app_url:
                btn_row.append(
                    {
                        "type": "link",
                        "text": btn.text,
                        "url": btn.web_app_url,
                    }
                )
            else:
                btn_row.append(
                    {
                        "type": "callback",
                        "text": btn.text,
                        "payload": btn.callback_data if btn.callback_data is not None else btn.text,
                    }
                )
        if btn_row:
            rows.append(btn_row)
    if not rows:
        return None
    return {
        "type": "inline_keyboard",
        "payload": {"buttons": rows},
    }


class MaxBotClient:
    """Async HTTP client for the MAX Bot API."""

    def __init__(
        self,
        token: str,
        base_url: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            headers={"Authorization": token},
            transport=transport,
            timeout=30.0,
        )

    async def get_updates(
        self,
        marker: int | None = None,
    ) -> tuple[list[dict[str, Any]], int | None]:
        """Poll MAX Bot API for incoming updates starting from an optional marker."""
        params = {"marker": marker} if marker is not None else None
        resp = await self._client.get("/updates", params=params)
        resp.raise_for_status()
        data = resp.json()
        return list(data.get("updates", [])), data.get("marker")

    async def send_message(
        self,
        chat_id: str,
        text: str,
        buttons: list[list[InlineButton]] | None = None,
    ) -> None:
        """Send a text message with optional inline keyboard buttons to a MAX chat."""
        payload: dict[str, Any] = {"text": text}
        if buttons:
            attachment = _build_inline_keyboard_attachment(buttons)
            if attachment is not None:
                payload["attachments"] = [attachment]

        resp = await self._client.post(
            "/messages",
            params={"chat_id": _normalize_chat_id(chat_id)},
            json=payload,
        )
        resp.raise_for_status()

    async def aclose(self) -> None:
        """Close the underlying async HTTP client."""
        await self._client.aclose()
