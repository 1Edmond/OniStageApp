from __future__ import annotations

import asyncio
import contextlib
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from scam_guard.adapters.base import MessengerAdapter
from scam_guard.core.schemas import Platform
from scam_guard.core.service import ScamGuardService

logger = logging.getLogger("scam_guard.scheduler")


class ReminderScheduler:
    """Periodic opt-in weekly reminder dispatcher shared across messenger adapters."""

    def __init__(
        self,
        service: ScamGuardService,
        adapters: dict[Platform, MessengerAdapter],
        interval_seconds: int = 3600,
    ) -> None:
        self._service = service
        self._adapters = adapters
        self._interval_seconds = interval_seconds
        self._task: asyncio.Task[Any] | None = None
        self._stop_event = asyncio.Event()

    async def run_once(self, now: datetime | None = None) -> int:
        """Deliver reminders to all currently due opted-in users and return sent count."""
        current_now = now if now is not None else datetime.now(UTC)
        try:
            await self._service.purge_stale_anonymous_sessions(current_now)
        except Exception:
            logger.exception("stale_sessions_purge_failed")
        cutoff = (current_now - timedelta(days=7)).isoformat()
        due = await self._service.list_due_reminders(cutoff)

        sent_count = 0
        for user_hash, lang, raw_chat_id in due:
            user = await self._service.get_user_by_hash(user_hash)
            if user is None:
                continue
            adapter = self._adapters.get(user.platform)
            if adapter is None:
                continue
            try:
                delivered = await adapter.send_reminder(raw_chat_id, lang)
            except (OSError, TimeoutError, RuntimeError, ValueError):
                logger.warning("reminder_delivery_error platform=%s", user.platform)
                delivered = False
            if delivered:
                await self._service.mark_reminder_sent(user_hash, current_now.isoformat())
                sent_count += 1
        return sent_count

    async def start(self) -> None:
        """Launch the periodic reminder loop in a background task."""
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        """Signal the periodic reminder loop to stop and await clean shutdown."""
        self._stop_event.set()
        if self._task is not None:
            if not self._task.done():
                self._task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await self._task
            self._task = None

    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await self.run_once()
            except Exception:
                logger.exception("reminder_scheduler_iteration_failed")
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self._interval_seconds)
            except TimeoutError:
                continue
