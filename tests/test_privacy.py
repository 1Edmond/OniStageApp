import io
import logging
import sqlite3
from pathlib import Path

import pytest
from cryptography.fernet import InvalidToken

from scam_guard.adapters.storage.sqlite_repo import (
    SimulationSessionRecord,
    SQLiteRepository,
)
from scam_guard.core.privacy.crypto import PrivacyCrypto
from scam_guard.core.privacy.logging import PrivacyLogFilter
from scam_guard.core.schemas import UserPreferences


def test_hmac_and_fernet_roundtrip():
    crypto = PrivacyCrypto(secret_salt="test-salt-152fz")
    h1 = crypto.hash_user_id("telegram", "123456789")
    h2 = crypto.hash_user_id("telegram", "123456789")
    h3 = crypto.hash_user_id("max", "123456789")
    assert h1 == h2
    assert h1 != h3
    assert len(h1) == 64
    assert "123456789" not in h1

    enc = crypto.encrypt_chat_id("987654321")
    assert "987654321" not in enc
    assert crypto.decrypt_chat_id(enc) == "987654321"


def test_crypto_explicit_encryption_key_and_empty_salt_guard():
    with pytest.raises(ValueError):
        PrivacyCrypto(secret_salt="   ")

    c1 = PrivacyCrypto(secret_salt="salt-a", encryption_key="custom-key-1")
    c2 = PrivacyCrypto(secret_salt="salt-a", encryption_key="custom-key-2")
    token = c1.encrypt_chat_id("555000")
    assert c1.decrypt_chat_id(token) == "555000"
    with pytest.raises(InvalidToken):
        c2.decrypt_chat_id(token)


def test_privacy_log_filter_masks_pii_and_ids():
    flt = PrivacyLogFilter()
    record = logging.LogRecord(
        name="scam_guard",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="User +79991234567 email test@example.com chat_id=987654321 text='secret'",
        args=(),
        exc_info=None,
    )
    assert flt.filter(record) is True
    rendered = record.getMessage()
    assert "+79991234567" not in rendered
    assert "test@example.com" not in rendered
    assert "987654321" not in rendered
    assert "secret" not in rendered


def test_privacy_log_filter_masks_args_usernames_cards_and_kv():
    flt = PrivacyLogFilter()
    record = logging.LogRecord(
        name="scam_guard",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='Handle %s user_id=%s raw_chat_id=%s message="%s" card=%s',
        args=("@teen_user", "112233", "445566", "donne moi le code", "4276 1234 5678 9012"),
        exc_info=None,
    )
    assert flt.filter(record) is True
    rendered = record.getMessage()
    assert "@teen_user" not in rendered
    assert "112233" not in rendered
    assert "445566" not in rendered
    assert "donne moi le code" not in rendered
    assert "4276 1234 5678 9012" not in rendered
    assert "9012" not in rendered


def test_privacy_log_filter_masks_pii_in_exception_traceback():
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    handler.addFilter(PrivacyLogFilter())

    logger = logging.getLogger("scam_guard.test.exc_privacy")
    logger.handlers = [handler]
    logger.setLevel(logging.INFO)
    logger.propagate = False

    payload = (
        "User +79991234567 email test@example.com handle @teen_user "
        "chat_id=987654321 text='secret_payload_xyz'"
    )
    try:
        raise ValueError(payload)
    except ValueError:
        logger.warning("Failed processing request", exc_info=True)

    output = stream.getvalue()
    assert "Traceback (most recent call last):" in output
    assert "ValueError:" in output
    assert "+79991234567" not in output
    assert "test@example.com" not in output
    assert "@teen_user" not in output
    assert "987654321" not in output
    assert "secret_payload_xyz" not in output
    assert "[REDACTED_PHONE]" in output
    assert "[REDACTED_EMAIL]" in output
    assert "[REDACTED_HANDLE]" in output
    assert "[REDACTED]" in output

    # Empty exc_info tuple (as produced when exc_info=True outside an active except) must stay clean
    empty_exc_record = logging.LogRecord(
        name="scam_guard",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="No active exception",
        args=(),
        exc_info=(None, None, None),
    )
    assert PrivacyLogFilter().filter(empty_exc_record) is True
    assert empty_exc_record.exc_info is None
    assert "NoneType" not in handler.format(empty_exc_record)


@pytest.mark.asyncio
async def test_sqlite_152fz_reminders_nulling_and_full_delete(tmp_path: Path):
    db_path = tmp_path / "nested" / "test.db"
    repo = SQLiteRepository(db_path)
    await repo.init()
    crypto = PrivacyCrypto(secret_salt="test-salt")
    u_hash = crypto.hash_user_id("telegram", "42")

    await repo.upsert_user(
        UserPreferences(user_hash=u_hash, platform="telegram", lang="fr", consent_given=True)
    )
    enc_chat = crypto.encrypt_chat_id("42")
    await repo.set_reminders(u_hash, True, enc_chat)

    due = await repo.list_due_reminders("2099-01-01T00:00:00+00:00")
    assert len(due) == 1 and due[0] == (u_hash, "fr", enc_chat)

    await repo.mark_reminder_sent(u_hash, "2026-06-01T12:00:00+00:00")
    assert await repo.list_due_reminders("2026-05-01T00:00:00+00:00") == []
    assert len(await repo.list_due_reminders("2026-07-01T00:00:00+00:00")) == 1

    await repo.set_reminders(u_hash, False, None)
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT reminders_enabled, encrypted_chat_id FROM users WHERE user_hash = ?",
            (u_hash,),
        ).fetchone()
        assert row == (0, None)

    await repo.save_simulation_session(
        SimulationSessionRecord(
            session_id="sess-1",
            user_hash=u_hash,
            scenario_id="free_game_gift",
            lang="fr",
            current_step=1,
            score=1,
            missed_sign_ids=["urgency"],
            completed=False,
        )
    )
    loaded = await repo.get_simulation_session("sess-1")
    assert loaded is not None
    assert loaded.missed_sign_ids == ["urgency"]

    await repo.delete_user_data(u_hash)
    assert await repo.get_user(u_hash) is None
    assert await repo.get_simulation_session("sess-1") is None


@pytest.mark.asyncio
async def test_sqlite_reminder_eligibility_and_upsert_preservation(tmp_path: Path):
    db_path = tmp_path / "test_elig.db"
    repo = SQLiteRepository(db_path)
    await repo.init()
    crypto = PrivacyCrypto(secret_salt="test-salt")

    u_paused = crypto.hash_user_id("max", "1")
    u_no_consent = crypto.hash_user_id("max", "2")
    u_active = crypto.hash_user_id("telegram", "3")

    await repo.upsert_user(
        UserPreferences(user_hash=u_paused, platform="max", lang="ru", consent_given=True, paused=True)
    )
    await repo.set_reminders(u_paused, True, crypto.encrypt_chat_id("1"))

    await repo.upsert_user(
        UserPreferences(user_hash=u_no_consent, platform="max", lang="ru", consent_given=False)
    )
    await repo.set_reminders(u_no_consent, True, crypto.encrypt_chat_id("2"))

    await repo.upsert_user(
        UserPreferences(user_hash=u_active, platform="telegram", lang="ru", consent_given=True)
    )
    enc_active = crypto.encrypt_chat_id("3")
    await repo.set_reminders(u_active, True, enc_active)

    # Updating user language while reminders_enabled=True should preserve encrypted_chat_id
    await repo.upsert_user(
        UserPreferences(
            user_hash=u_active,
            platform="telegram",
            lang="fr",
            consent_given=True,
            reminders_enabled=True,
        )
    )
    due = await repo.list_due_reminders("2099-01-01T00:00:00+00:00")
    assert due == [(u_active, "fr", enc_active)]

    # Disabling via upsert_user must null encrypted_chat_id
    await repo.upsert_user(
        UserPreferences(
            user_hash=u_active,
            platform="telegram",
            lang="fr",
            consent_given=True,
            reminders_enabled=False,
        )
    )
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT reminders_enabled, encrypted_chat_id FROM users WHERE user_hash = ?",
            (u_active,),
        ).fetchone()
        assert row == (0, None)
