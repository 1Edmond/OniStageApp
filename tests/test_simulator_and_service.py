import logging
import sqlite3
from pathlib import Path

import pytest

from scam_guard.adapters.storage.sqlite_repo import SQLiteRepository
from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.llm import OptionalLLMDetector
from scam_guard.core.detection.ml_model import MLDetector
from scam_guard.core.detection.pipeline import DetectionPipeline
from scam_guard.core.detection.rules import RuleDetector
from scam_guard.core.knowledge.loader import load_knowledge_base
from scam_guard.core.privacy.crypto import PrivacyCrypto
from scam_guard.core.privacy.logging import PrivacyLogFilter
from scam_guard.core.service import ScamGuardService
from scam_guard.core.simulator.engine import SimulatorEngine, SimulatorError


@pytest.mark.asyncio
async def test_simulator_scores_and_tracks_missed_signs_and_rejects_bad_states(
    tmp_path: Path,
) -> None:
    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / "sim.db")
    await repo.init()
    engine = SimulatorEngine(kb, repo)

    progress = await engine.start_session("free_game_gift", "fr")
    assert progress.completed is False
    assert progress.current_step is not None
    assert len(progress.session_id) == 16

    scenario = kb.get_scenario("free_game_gift")
    for idx, step in enumerate(scenario.steps):
        chosen = next(c for c in step.choices if c.is_safe == (idx != 1))
        progress = await engine.submit_answer(progress.session_id, chosen.id)

    assert progress.completed is True
    assert progress.score == 2
    assert progress.max_score == 3
    assert len(progress.missed_signs) >= 1

    with pytest.raises(SimulatorError, match="already completed"):
        await engine.submit_answer(progress.session_id, "any")

    with pytest.raises(SimulatorError, match="Unknown session"):
        await engine.submit_answer("missing-session", "any")


@pytest.mark.asyncio
async def test_simulator_list_scenarios_bilingual_and_error_boundaries(
    tmp_path: Path,
) -> None:
    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / "sim2.db")
    await repo.init()
    engine = SimulatorEngine(kb, repo)

    fr_list = engine.list_scenarios("fr")
    ru_list = engine.list_scenarios("ru")
    assert len(fr_list) == 6
    assert len(ru_list) == 6
    assert fr_list[0].title != ru_list[0].title
    assert fr_list[0].total_steps >= 3

    with pytest.raises(SimulatorError, match="Unknown scenario"):
        await engine.start_session("nonexistent_scenario", "ru")

    progress = await engine.start_session("free_game_gift", "ru", user_hash="user-hash-1")
    assert progress.current_step is not None
    assert progress.current_step.step_index == 0
    assert progress.current_step.total_steps == 3
    assert progress.last_feedback is None

    with pytest.raises(SimulatorError, match="Unknown choice"):
        await engine.submit_answer(progress.session_id, "bad_choice_id")

    # Verify duplicate missed signs across steps are deduplicated preserving order
    scenario = kb.get_scenario("free_game_gift")
    step0_risky = next(c for c in scenario.steps[0].choices if not c.is_safe)
    p1 = await engine.submit_answer(progress.session_id, step0_risky.id)
    assert p1.completed is False
    assert p1.last_feedback == step0_risky.feedback["ru"]
    assert p1.current_step is not None
    assert p1.current_step.step_index == 1


@pytest.mark.asyncio
async def test_service_consent_cooldown_and_zero_text_stored_or_logged(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    db_path = tmp_path / "svc.db"
    kb = load_knowledge_base()
    repo = SQLiteRepository(db_path)
    await repo.init()
    crypto = PrivacyCrypto("salt-152fz")
    pipeline = DetectionPipeline(
        kb=kb,
        rule_detector=RuleDetector(),
        ml_detector=MLDetector(None),
        llm_detector=OptionalLLMDetector(False, "", "", None, 5.0),
        guardrails=GuardrailFilter(),
    )
    service = ScamGuardService(
        kb, pipeline, SimulatorEngine(kb, repo), repo, crypto, group_cooldown_seconds=60
    )

    marker_text = "MARKER_UNIQUE_TEXT_999 Urgent envoie le code SMS vite! +79991112233"
    r1 = await service.analyze_passive_message("telegram", "u1", "grp1", True, marker_text)
    assert r1.silence is True

    prefs = await service.get_or_create_user("telegram", "u1", "fr")
    await service.grant_consent(prefs.user_hash)

    logger = logging.getLogger("scam_guard")
    logger.addFilter(PrivacyLogFilter())
    with caplog.at_level(logging.INFO, logger="scam_guard"):
        # Benign message must stay silent and must NOT start group cooldown
        benign = await service.analyze_passive_message(
            "telegram", "u1", "grp1", True, "Salut, on se voit apres les cours ?"
        )
        assert benign.silence is True

        r2 = await service.analyze_passive_message("telegram", "u1", "grp1", True, marker_text)
        assert r2.silence is False
        r3 = await service.analyze_passive_message("telegram", "u1", "grp1", True, marker_text)
        assert r3.silence is True

        # Separate group chat is unaffected by grp1 cooldown
        r_other_grp = await service.analyze_passive_message(
            "telegram", "u1", "grp2", True, marker_text
        )
        assert r_other_grp.silence is False

    # Pause disables passive analysis
    await service.toggle_pause(prefs.user_hash)
    r4 = await service.analyze_passive_message("telegram", "u1", "priv1", False, marker_text)
    assert r4.silence is True

    assert "MARKER_UNIQUE_TEXT_999" not in caplog.text
    assert "9991112233" not in caplog.text
    with sqlite3.connect(db_path) as conn:
        dump = "\n".join(conn.iterdump())
    assert "MARKER_UNIQUE_TEXT_999" not in dump
    assert "9991112233" not in dump


@pytest.mark.asyncio
async def test_service_preferences_reminders_simulation_and_delete_my_data(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "svc_prefs.db"
    kb = load_knowledge_base()
    repo = SQLiteRepository(db_path)
    await repo.init()
    crypto = PrivacyCrypto("salt-152fz-prefs")
    pipeline = DetectionPipeline(
        kb=kb,
        rule_detector=RuleDetector(),
        ml_detector=MLDetector(None),
        llm_detector=OptionalLLMDetector(False, "", "", None, 5.0),
        guardrails=GuardrailFilter(),
    )
    service = ScamGuardService(kb, pipeline, SimulatorEngine(kb, repo), repo, crypto)

    prefs = await service.get_or_create_user("max", "user-42", default_lang="ru")
    assert prefs.user_hash == service.hash_user("max", "user-42")
    assert prefs.lang == "ru"
    assert prefs.consent_given is False

    fetched = await service.get_user_by_hash(prefs.user_hash)
    assert fetched == prefs

    updated_lang = await service.set_language(prefs.user_hash, "fr")
    assert updated_lang.lang == "fr"
    await service.grant_consent(prefs.user_hash)

    # Toggle reminders ON: encrypted_chat_id stored encrypted, decrypted in list_due_reminders
    rem_on = await service.toggle_reminders(prefs.user_hash, "chat-987654")
    assert rem_on.reminders_enabled is True
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT reminders_enabled, encrypted_chat_id FROM users WHERE user_hash = ?",
            (prefs.user_hash,),
        ).fetchone()
        assert row is not None
        assert row[0] == 1
        assert row[1] is not None and "chat-987654" not in row[1]

    due = await service.list_due_reminders("2099-01-01T00:00:00+00:00")
    assert due == [(prefs.user_hash, "fr", "chat-987654")]

    await service.mark_reminder_sent(prefs.user_hash, "2026-06-01T12:00:00+00:00")
    assert await service.list_due_reminders("2026-05-01T00:00:00+00:00") == []

    # Toggle reminders OFF: encrypted_chat_id immediately nulled
    rem_off = await service.toggle_reminders(prefs.user_hash, "chat-987654")
    assert rem_off.reminders_enabled is False
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT reminders_enabled, encrypted_chat_id FROM users WHERE user_hash = ?",
            (prefs.user_hash,),
        ).fetchone()
        assert row == (0, None)

    # Knowledge, simulation, and on-demand analysis facades
    signs = await service.list_signs("fr")
    assert len(signs) == 12
    scenarios = await service.list_scenarios("fr")
    assert len(scenarios) == 6

    sim = await service.start_simulation("free_game_gift", "fr", user_hash=prefs.user_hash)
    assert sim.current_step is not None
    step_choice = sim.current_step.choices[0].id
    sim_next = await service.answer_simulation(sim.session_id, step_choice)
    assert sim_next.last_feedback is not None

    on_demand = await service.analyze_on_demand(
        "Urgent ! Clique sur http://bit.ly/gift et envoie le code SMS !", "fr"
    )
    assert on_demand.silence is False
    assert on_demand.has_signs is True

    # Delete all data for user
    await service.delete_my_data(prefs.user_hash)
    assert await service.get_user_by_hash(prefs.user_hash) is None
    assert await repo.get_simulation_session(sim.session_id) is None
