from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from scam_guard.adapters.storage.sqlite_repo import SQLiteRepository
from scam_guard.core.detection.pipeline import DetectionPipeline
from scam_guard.core.knowledge.loader import KnowledgeBase
from scam_guard.core.privacy.crypto import PrivacyCrypto
from scam_guard.core.schemas import (
    AnalyzeResult,
    Language,
    Platform,
    ScamSign,
    ScenarioOverview,
    SimulationProgress,
    UserPreferences,
)
from scam_guard.core.simulator.engine import SimulatorEngine

logger = logging.getLogger("scam_guard.service")


class ScamGuardService:
    """Core application facade shared across Telegram, MAX, scheduler, and FastAPI."""

    def __init__(
        self,
        kb: KnowledgeBase,
        pipeline: DetectionPipeline,
        simulator: SimulatorEngine,
        repo: SQLiteRepository,
        crypto: PrivacyCrypto,
        group_cooldown_seconds: int = 60,
        simulation_session_ttl_days: int = 7,
    ) -> None:
        self._kb = kb
        self._pipeline = pipeline
        self._simulator = simulator
        self._repo = repo
        self._crypto = crypto
        self._group_cooldown_seconds = group_cooldown_seconds
        self._simulation_session_ttl_days = simulation_session_ttl_days

    def hash_user(self, platform: Platform, raw_user_id: str) -> str:
        """Return deterministic HMAC-SHA256 pseudonym for a platform user ID."""
        return self._crypto.hash_user_id(platform, raw_user_id)

    async def get_or_create_user(
        self,
        platform: Platform,
        raw_user_id: str,
        default_lang: Language = "ru",
    ) -> UserPreferences:
        """Load existing pseudonymized user preferences or create defaults."""
        user_hash = self._crypto.hash_user_id(platform, raw_user_id)
        existing = await self._repo.get_user(user_hash)
        if existing is not None:
            return existing

        prefs = UserPreferences(
            user_hash=user_hash,
            platform=platform,
            lang=default_lang,
        )
        await self._repo.upsert_user(prefs)
        return prefs

    async def get_user_by_hash(self, user_hash: str) -> UserPreferences | None:
        """Fetch user preferences by pseudonymized user_hash."""
        return await self._repo.get_user(user_hash)

    async def set_language(self, user_hash: str, lang: Language) -> UserPreferences:
        """Update preferred language for an existing user."""
        user = await self._require_user(user_hash)
        updated = user.model_copy(update={"lang": lang})
        await self._repo.upsert_user(updated)
        return updated

    async def grant_consent(self, user_hash: str) -> UserPreferences:
        """Record explicit opt-in consent for passive message analysis."""
        user = await self._require_user(user_hash)
        if user.consent_given:
            return user
        updated = user.model_copy(update={"consent_given": True})
        await self._repo.upsert_user(updated)
        return updated

    async def toggle_pause(self, user_hash: str) -> UserPreferences:
        """Toggle passive analysis pause flag for an existing user."""
        user = await self._require_user(user_hash)
        return await self.set_pause(user_hash, not user.paused)

    async def set_pause(self, user_hash: str, paused: bool) -> UserPreferences:
        """Set the passive analysis pause flag explicitly."""
        user = await self._require_user(user_hash)
        if user.paused == paused:
            return user
        updated = user.model_copy(update={"paused": paused})
        await self._repo.upsert_user(updated)
        return updated

    async def toggle_reminders(self, user_hash: str, raw_chat_id: str) -> UserPreferences:
        """Toggle weekly reminders, encrypting chat_id on enable and nulling on disable."""
        user = await self._require_user(user_hash)
        return await self.set_reminders(user_hash, not user.reminders_enabled, raw_chat_id)

    async def set_reminders(
        self,
        user_hash: str,
        enabled: bool,
        raw_chat_id: str | None = None,
    ) -> UserPreferences:
        """Set weekly reminders explicitly, encrypting chat_id only when enabled."""
        user = await self._require_user(user_hash)
        if not enabled:
            if user.reminders_enabled:
                await self._repo.set_reminders(user_hash, False, None)
            return user.model_copy(update={"reminders_enabled": False})
        if not raw_chat_id:
            raise ValueError("raw_chat_id is required to enable reminders")
        encrypted_chat_id = self._crypto.encrypt_chat_id(raw_chat_id)
        await self._repo.set_reminders(user_hash, True, encrypted_chat_id)
        return user.model_copy(update={"reminders_enabled": True})

    async def delete_my_data(self, user_hash: str) -> None:
        """Permanently delete user profile and simulation history (152-FZ)."""
        await self._repo.delete_user_data(user_hash)

    async def list_signs(self, lang: Language) -> list[ScamSign]:
        """Return all 12 canonical scam manipulation signs."""
        _ = lang
        return self._kb.list_signs()

    async def list_scenarios(self, lang: Language) -> list[ScenarioOverview]:
        """Return localized overviews of all 6 educational scenarios."""
        return self._simulator.list_scenarios(lang)

    async def start_simulation(
        self,
        scenario_id: str,
        lang: Language,
        user_hash: str | None = None,
    ) -> SimulationProgress:
        """Start an interactive simulation session."""
        return await self._simulator.start_session(scenario_id, lang, user_hash=user_hash)

    async def answer_simulation(
        self,
        session_id: str,
        choice_id: str,
        user_hash: str | None = None,
    ) -> SimulationProgress:
        """Submit a user choice for an active simulation session."""
        return await self._simulator.submit_answer(session_id, choice_id, user_hash=user_hash)

    async def purge_stale_anonymous_sessions(self, now: datetime | None = None) -> int:
        """Delete abandoned anonymous simulation sessions older than the configured TTL."""
        current = now if now is not None else datetime.now(UTC)
        cutoff = (current - timedelta(days=self._simulation_session_ttl_days)).isoformat()
        return await self._repo.purge_anonymous_sessions(cutoff)

    async def analyze_passive_message(
        self,
        platform: Platform,
        raw_user_id: str,
        raw_chat_id: str,
        is_group: bool,
        text: str,
    ) -> AnalyzeResult:
        """Analyze a passive message only when consented, unpaused, and outside group cooldown."""
        user_hash = self._crypto.hash_user_id(platform, raw_user_id)
        user = await self._repo.get_user(user_hash)
        if user is None or not user.consent_given or user.paused:
            return AnalyzeResult(has_signs=False, detected_signs=[], silence=True)

        now = datetime.now(UTC)
        chat_hash: str | None = None
        if is_group and self._group_cooldown_seconds > 0:
            chat_hash = self._crypto.hash_user_id(platform, raw_chat_id)
            last_alert_raw = await self._repo.get_group_cooldown(chat_hash)
            if last_alert_raw:
                try:
                    last_alert = datetime.fromisoformat(last_alert_raw)
                except ValueError:
                    last_alert = None
                if last_alert is not None:
                    if last_alert.tzinfo is None:
                        last_alert = last_alert.replace(tzinfo=UTC)
                    if (now - last_alert).total_seconds() < self._group_cooldown_seconds:
                        return AnalyzeResult(has_signs=False, detected_signs=[], silence=True)

        result = await self._pipeline.analyze(text, user.lang)
        if chat_hash is not None and not result.silence:
            await self._repo.set_group_cooldown(chat_hash, now.isoformat())

        logger.info(
            "passive_analysis platform=%s is_group=%s silence=%s sign_count=%d",
            platform,
            is_group,
            result.silence,
            len(result.detected_signs),
        )
        return result

    async def analyze_on_demand(self, text: str, lang: Language) -> AnalyzeResult:
        """Run explicit on-demand sign analysis without persisting text."""
        result = await self._pipeline.analyze(text, lang)
        logger.info(
            "on_demand_analysis lang=%s silence=%s sign_count=%d",
            lang,
            result.silence,
            len(result.detected_signs),
        )
        return result

    async def list_due_reminders(self, older_than_iso: str) -> list[tuple[str, Language, str]]:
        """Fetch due opt-in reminders with decrypted raw_chat_id."""
        rows = await self._repo.list_due_reminders(older_than_iso)
        return [
            (user_hash, lang, self._crypto.decrypt_chat_id(encrypted_chat_id))
            for user_hash, lang, encrypted_chat_id in rows
        ]

    async def mark_reminder_sent(self, user_hash: str, sent_at_iso: str) -> None:
        """Persist delivery timestamp for a sent reminder."""
        await self._repo.mark_reminder_sent(user_hash, sent_at_iso)

    async def _require_user(self, user_hash: str) -> UserPreferences:
        user = await self._repo.get_user(user_hash)
        if user is None:
            raise ValueError(f"Unknown user_hash: {user_hash}")
        return user
