import json
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import aiosqlite
from pydantic import BaseModel, Field

from scam_guard.core.schemas import Language, Platform, UserPreferences

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    user_hash TEXT PRIMARY KEY,
    platform TEXT NOT NULL CHECK (platform IN ('telegram', 'max', 'api')),
    lang TEXT NOT NULL CHECK (lang IN ('fr', 'ru')) DEFAULT 'ru',
    consent_given INTEGER NOT NULL CHECK (consent_given IN (0, 1)) DEFAULT 0,
    paused INTEGER NOT NULL CHECK (paused IN (0, 1)) DEFAULT 0,
    reminders_enabled INTEGER NOT NULL CHECK (reminders_enabled IN (0, 1)) DEFAULT 0,
    encrypted_chat_id TEXT NULL,
    last_reminder_at TEXT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS simulation_sessions (
    session_id TEXT PRIMARY KEY,
    user_hash TEXT NULL,
    scenario_id TEXT NOT NULL,
    lang TEXT NOT NULL CHECK (lang IN ('fr', 'ru')),
    current_step INTEGER NOT NULL,
    score INTEGER NOT NULL DEFAULT 0,
    missed_sign_ids_json TEXT NOT NULL DEFAULT '[]',
    completed INTEGER NOT NULL CHECK (completed IN (0, 1)) DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS group_cooldowns (
    chat_hash TEXT PRIMARY KEY,
    last_alert_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_simulation_sessions_user_updated
    ON simulation_sessions (user_hash, updated_at);
"""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class SimulationSessionRecord(BaseModel):
    """Persisted progress snapshot for a scenario simulation."""

    session_id: str
    user_hash: str | None = None
    scenario_id: str
    lang: Language
    current_step: int
    score: int = 0
    missed_sign_ids: list[str] = Field(default_factory=list)
    completed: bool = False


class SQLiteRepository:
    """Async SQLite repository storing only pseudonymized metadata (152-FZ)."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path

    async def init(self) -> None:
        """Create database directory and initialize required tables."""
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(self._db_path) as db:
            await db.executescript(_SCHEMA_SQL)
            await db.commit()

    async def get_user(self, user_hash: str) -> UserPreferences | None:
        """Fetch user preferences by pseudonymized user_hash."""
        async with (
            aiosqlite.connect(self._db_path) as db,
            db.execute(
                """
                SELECT user_hash, platform, lang, consent_given, paused, reminders_enabled
                FROM users
                WHERE user_hash = ?
                """,
                (user_hash,),
            ) as cursor,
        ):
            row = await cursor.fetchone()
        if row is None:
            return None
        return UserPreferences(
            user_hash=row[0],
            platform=cast(Platform, row[1]),
            lang=cast(Language, row[2]),
            consent_given=bool(row[3]),
            paused=bool(row[4]),
            reminders_enabled=bool(row[5]),
        )

    async def upsert_user(self, prefs: UserPreferences) -> None:
        """Insert or update user preferences, nulling encrypted_chat_id when reminders are off."""
        now = _utc_now_iso()
        async with aiosqlite.connect(self._db_path) as db:
            await db.execute(
                """
                INSERT INTO users (
                    user_hash, platform, lang, consent_given, paused,
                    reminders_enabled, encrypted_chat_id, last_reminder_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?)
                ON CONFLICT(user_hash) DO UPDATE SET
                    platform = excluded.platform,
                    lang = excluded.lang,
                    consent_given = excluded.consent_given,
                    paused = excluded.paused,
                    reminders_enabled = excluded.reminders_enabled,
                    encrypted_chat_id = CASE
                        WHEN excluded.reminders_enabled = 0 THEN NULL
                        ELSE users.encrypted_chat_id
                    END,
                    updated_at = excluded.updated_at
                """,
                (
                    prefs.user_hash,
                    prefs.platform,
                    prefs.lang,
                    int(prefs.consent_given),
                    int(prefs.paused),
                    int(prefs.reminders_enabled),
                    now,
                ),
            )
            await db.commit()

    async def set_reminders(
        self,
        user_hash: str,
        enabled: bool,
        encrypted_chat_id: str | None,
    ) -> None:
        """Toggle reminders; immediately nulls encrypted_chat_id when disabled."""
        if enabled and not encrypted_chat_id:
            raise ValueError("encrypted_chat_id must be provided when enabling reminders.")

        stored_chat_id = encrypted_chat_id if enabled else None
        now = _utc_now_iso()
        async with aiosqlite.connect(self._db_path) as db:
            await db.execute(
                """
                UPDATE users
                SET reminders_enabled = ?,
                    encrypted_chat_id = ?,
                    updated_at = ?
                WHERE user_hash = ?
                """,
                (int(enabled), stored_chat_id, now, user_hash),
            )
            await db.commit()

    async def list_due_reminders(self, older_than_iso: str) -> list[tuple[str, Language, str]]:
        """Return (user_hash, lang, encrypted_chat_id) eligible for a weekly reminder."""
        async with (
            aiosqlite.connect(self._db_path) as db,
            db.execute(
                """
                SELECT user_hash, lang, encrypted_chat_id
                FROM users
                WHERE reminders_enabled = 1
                  AND paused = 0
                  AND consent_given = 1
                  AND encrypted_chat_id IS NOT NULL
                  AND (last_reminder_at IS NULL OR last_reminder_at <= ?)
                """,
                (older_than_iso,),
            ) as cursor,
        ):
            rows = await cursor.fetchall()
        return [(row[0], cast(Language, row[1]), row[2]) for row in rows]

    async def mark_reminder_sent(self, user_hash: str, sent_at_iso: str) -> None:
        """Record timestamp of the most recently delivered reminder."""
        now = _utc_now_iso()
        async with aiosqlite.connect(self._db_path) as db:
            await db.execute(
                """
                UPDATE users
                SET last_reminder_at = ?,
                    updated_at = ?
                WHERE user_hash = ?
                """,
                (sent_at_iso, now, user_hash),
            )
            await db.commit()

    async def delete_user_data(self, user_hash: str) -> None:
        """Permanently delete user profile and simulation sessions in one transaction."""
        async with aiosqlite.connect(self._db_path) as db:
            await db.execute(
                "DELETE FROM simulation_sessions WHERE user_hash = ?",
                (user_hash,),
            )
            await db.execute(
                "DELETE FROM users WHERE user_hash = ?",
                (user_hash,),
            )
            await db.commit()

    async def purge_anonymous_sessions(self, older_than_iso: str) -> int:
        """Delete anonymous simulation sessions last updated before the cutoff."""
        async with aiosqlite.connect(self._db_path) as db:
            cursor = await db.execute(
                """
                DELETE FROM simulation_sessions
                WHERE user_hash IS NULL AND updated_at < ?
                """,
                (older_than_iso,),
            )
            deleted = max(cursor.rowcount or 0, 0)
            await db.commit()
        return deleted

    async def get_group_cooldown(self, chat_hash: str) -> str | None:
        """Return the last alert timestamp for a group chat hash."""
        async with (
            aiosqlite.connect(self._db_path) as db,
            db.execute(
                "SELECT last_alert_at FROM group_cooldowns WHERE chat_hash = ?",
                (chat_hash,),
            ) as cursor,
        ):
            row = await cursor.fetchone()
        return row[0] if row is not None else None

    async def set_group_cooldown(self, chat_hash: str, alerted_at_iso: str) -> None:
        """Persist the last alert timestamp for a group chat hash."""
        async with aiosqlite.connect(self._db_path) as db:
            await db.execute(
                """
                INSERT INTO group_cooldowns (chat_hash, last_alert_at)
                VALUES (?, ?)
                ON CONFLICT(chat_hash) DO UPDATE SET
                    last_alert_at = excluded.last_alert_at
                """,
                (chat_hash, alerted_at_iso),
            )
            await db.commit()

    async def save_simulation_session(self, record: SimulationSessionRecord) -> None:
        """Persist or update a simulation session snapshot without any message text."""
        now = _utc_now_iso()
        missed_json = json.dumps(record.missed_sign_ids)
        async with aiosqlite.connect(self._db_path) as db:
            await db.execute(
                """
                INSERT INTO simulation_sessions (
                    session_id, user_hash, scenario_id, lang, current_step,
                    score, missed_sign_ids_json, completed, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    user_hash = excluded.user_hash,
                    scenario_id = excluded.scenario_id,
                    lang = excluded.lang,
                    current_step = excluded.current_step,
                    score = excluded.score,
                    missed_sign_ids_json = excluded.missed_sign_ids_json,
                    completed = excluded.completed,
                    updated_at = excluded.updated_at
                """,
                (
                    record.session_id,
                    record.user_hash,
                    record.scenario_id,
                    record.lang,
                    record.current_step,
                    record.score,
                    missed_json,
                    int(record.completed),
                    now,
                ),
            )
            await db.commit()

    async def get_simulation_session(self, session_id: str) -> SimulationSessionRecord | None:
        """Load a persisted simulation session by ID."""
        async with (
            aiosqlite.connect(self._db_path) as db,
            db.execute(
                """
                SELECT session_id, user_hash, scenario_id, lang, current_step,
                       score, missed_sign_ids_json, completed
                FROM simulation_sessions
                WHERE session_id = ?
                """,
                (session_id,),
            ) as cursor,
        ):
            row = await cursor.fetchone()
        if row is None:
            return None
        return SimulationSessionRecord(
            session_id=row[0],
            user_hash=row[1],
            scenario_id=row[2],
            lang=cast(Language, row[3]),
            current_step=row[4],
            score=row[5],
            missed_sign_ids=json.loads(row[6]),
            completed=bool(row[7]),
        )
