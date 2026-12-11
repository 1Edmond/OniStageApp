import shutil
from pathlib import Path

import pytest
import yaml

from scam_guard.core.knowledge.loader import (
    KnowledgeValidationError,
    load_knowledge_base,
)

REQUIRED_I18N_KEYS = (
    "welcome_title",
    "consent_prompt",
    "btn_activate",
    "consent_saved",
    "choose_language",
    "menu_train",
    "menu_signs",
    "menu_miniapp",
    "menu_settings",
    "menu_ready",
    "alert_header",
    "alert_btn_details",
    "alert_btn_practice",
    "alert_fallback_safe",
    "settings_title",
    "btn_pause",
    "btn_resume",
    "btn_reminders_on",
    "btn_reminders_off",
    "btn_lang",
    "btn_my_data",
    "btn_delete_data",
    "btn_back",
    "data_deleted",
    "my_data_summary",
    "sim_choose_scenario",
    "sim_score_summary",
    "sim_missed_header",
    "sim_perfect",
    "reminder_message",
    "signs_list_header",
)

FORBIDDEN_SUBSTRINGS = (
    "c'est une arnaque",
    "это мошенничество",
    "это обман",
    "police",
    "полици",
    "мвд",
    "mvd",
    "commissariat",
    "parents",
    "родител",
    "école",
    "школ",
    "bloquer la carte",
    "bloque ta carte",
    "заблокируй карту",
    "блокируй карту",
)


def _copy_knowledge_files(target_dir: Path) -> None:
    src_dir = Path("src/scam_guard/core/knowledge")
    for fname in ("signs.yaml", "scenarios.yaml", "i18n.yaml"):
        shutil.copy(src_dir / fname, target_dir / fname)


def test_knowledge_base_has_exact_12_signs_and_6_scenarios():
    kb = load_knowledge_base()
    signs = kb.list_signs()
    scenarios = kb.list_scenarios()

    assert len(signs) == 12
    assert len(scenarios) == 6

    sign_ids = {s.id for s in signs}
    scenario_ids = {sc.id for sc in scenarios}
    assert len(sign_ids) == 12
    assert len(scenario_ids) == 6

    for sign in signs:
        assert sign.name["fr"].strip() and sign.name["ru"].strip()
        assert sign.short_explanation["fr"].strip() and sign.short_explanation["ru"].strip()
        assert sign.full_explanation["fr"].strip() and sign.full_explanation["ru"].strip()
        assert sign.recommended_scenario_id in scenario_ids
        assert kb.get_sign(sign.id).id == sign.id

    covered_signs = set()
    for sc in scenarios:
        assert sc.title["fr"].strip() and sc.title["ru"].strip()
        assert sc.description["fr"].strip() and sc.description["ru"].strip()
        assert 3 <= len(sc.steps) <= 4
        assert kb.get_scenario(sc.id).id == sc.id
        covered_signs.update(sc.target_sign_ids)
        for step in sc.steps:
            assert step.speaker_message["fr"].strip() and step.speaker_message["ru"].strip()
            assert any(c.is_safe for c in step.choices)
            risky_choices = [c for c in step.choices if not c.is_safe]
            assert risky_choices
            for choice in step.choices:
                assert choice.label["fr"].strip() and choice.label["ru"].strip()
                assert choice.feedback["fr"].strip() and choice.feedback["ru"].strip()
                if not choice.is_safe:
                    assert choice.missed_sign_ids
                for mid in choice.missed_sign_ids:
                    assert mid in sign_ids

    assert covered_signs == sign_ids

    for key in REQUIRED_I18N_KEYS:
        assert kb.t(key, "fr").strip()
        assert kb.t(key, "ru").strip()

    assert "2" in kb.t("alert_header", "fr", count=2)
    assert "2" in kb.t("alert_header", "ru", count=2)
    assert "2" in kb.t("sim_score_summary", "fr", score=2, max_score=3)
    assert "3" in kb.t("sim_score_summary", "ru", score=2, max_score=3)


def test_knowledge_base_respects_neutral_pedagogical_constraints():
    kb = load_knowledge_base()
    pedagogical_texts: list[str] = []
    for sign in kb.list_signs():
        for lang in ("fr", "ru"):
            pedagogical_texts.extend(
                [
                    sign.name[lang],
                    sign.short_explanation[lang],
                    sign.full_explanation[lang],
                ]
            )
    for sc in kb.list_scenarios():
        for lang in ("fr", "ru"):
            pedagogical_texts.extend([sc.title[lang], sc.description[lang]])
        for step in sc.steps:
            for choice in step.choices:
                for lang in ("fr", "ru"):
                    pedagogical_texts.extend([choice.label[lang], choice.feedback[lang]])
    for key in REQUIRED_I18N_KEYS:
        pedagogical_texts.append(kb.t(key, "fr"))
        pedagogical_texts.append(kb.t(key, "ru"))

    for text in pedagogical_texts:
        lowered = text.lower()
        for forbidden in FORBIDDEN_SUBSTRINGS:
            assert forbidden not in lowered, f"Forbidden phrase '{forbidden}' found in: {text}"


def test_knowledge_loader_rejects_wrong_sign_count(tmp_path: Path):
    _copy_knowledge_files(tmp_path)

    data = yaml.safe_load((tmp_path / "signs.yaml").read_text(encoding="utf-8"))
    data["signs"] = data["signs"][:11]
    (tmp_path / "signs.yaml").write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")

    with pytest.raises(KnowledgeValidationError, match="12"):
        load_knowledge_base(tmp_path)


def test_knowledge_loader_rejects_wrong_scenario_count(tmp_path: Path):
    _copy_knowledge_files(tmp_path)

    data = yaml.safe_load((tmp_path / "scenarios.yaml").read_text(encoding="utf-8"))
    data["scenarios"] = data["scenarios"][:5]
    (tmp_path / "scenarios.yaml").write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")

    with pytest.raises(KnowledgeValidationError, match="6"):
        load_knowledge_base(tmp_path)


def test_knowledge_loader_rejects_unknown_references_and_missing_safe_choice(tmp_path: Path):
    _copy_knowledge_files(tmp_path)

    # Unknown recommended_scenario_id
    signs_data = yaml.safe_load((tmp_path / "signs.yaml").read_text(encoding="utf-8"))
    signs_data["signs"][0]["recommended_scenario_id"] = "nonexistent_scenario"
    (tmp_path / "signs.yaml").write_text(yaml.safe_dump(signs_data, allow_unicode=True), encoding="utf-8")
    with pytest.raises(KnowledgeValidationError, match="unknown scenario"):
        load_knowledge_base(tmp_path)

    # Restore signs.yaml and break scenario safe choices
    _copy_knowledge_files(tmp_path)
    sc_data = yaml.safe_load((tmp_path / "scenarios.yaml").read_text(encoding="utf-8"))
    for choice in sc_data["scenarios"][0]["steps"][0]["choices"]:
        choice["is_safe"] = False
    (tmp_path / "scenarios.yaml").write_text(yaml.safe_dump(sc_data, allow_unicode=True), encoding="utf-8")
    with pytest.raises(KnowledgeValidationError, match="safe choice"):
        load_knowledge_base(tmp_path)


def test_knowledge_loader_rejects_uncovered_sign_and_empty_i18n(tmp_path: Path):
    _copy_knowledge_files(tmp_path)

    sc_data = yaml.safe_load((tmp_path / "scenarios.yaml").read_text(encoding="utf-8"))
    # Remove a unique sign from target_sign_ids so all 12 are no longer covered
    sc_data["scenarios"][5]["target_sign_ids"] = ["emotional_manipulation"]
    (tmp_path / "scenarios.yaml").write_text(yaml.safe_dump(sc_data, allow_unicode=True), encoding="utf-8")
    with pytest.raises(KnowledgeValidationError, match="cover all 12 signs"):
        load_knowledge_base(tmp_path)

    _copy_knowledge_files(tmp_path)
    i18n_data = yaml.safe_load((tmp_path / "i18n.yaml").read_text(encoding="utf-8"))
    i18n_data["messages"]["welcome_title"]["ru"] = "   "
    (tmp_path / "i18n.yaml").write_text(yaml.safe_dump(i18n_data, allow_unicode=True), encoding="utf-8")
    with pytest.raises(KnowledgeValidationError, match="Incomplete i18n"):
        load_knowledge_base(tmp_path)


def test_knowledge_base_raises_key_error_for_unknown_lookups():
    kb = load_knowledge_base()
    with pytest.raises(KeyError):
        kb.get_sign("unknown_sign")
    with pytest.raises(KeyError):
        kb.get_scenario("unknown_scenario")
    with pytest.raises(KeyError):
        kb.t("unknown_key", "fr")


def test_fake_school_admin_fr_label_uses_habituel_not_habitue():
    kb = load_knowledge_base()
    scenario = kb.get_scenario("fake_school_admin")
    fr_labels = [c.label["fr"] for c in scenario.steps[0].choices]
    assert any("portail officiel habituel" in lbl for lbl in fr_labels)
    assert all("habitué" not in lbl for lbl in fr_labels)
