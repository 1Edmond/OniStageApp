from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from scam_guard.core.schemas import Language, ScamSign, ScenarioDefinition


class KnowledgeValidationError(ValueError):
    """Raised when YAML knowledge files violate count, translation, or reference rules."""


class _SignsFile(BaseModel):
    signs: list[ScamSign]


class _ScenariosFile(BaseModel):
    scenarios: list[ScenarioDefinition]


class _I18nFile(BaseModel):
    messages: dict[str, dict[Language, str]] = Field(default_factory=dict)


class KnowledgeBase:
    """In-memory validated store for bilingual signs, scenarios, and UI messages."""

    def __init__(
        self,
        signs: list[ScamSign],
        scenarios: list[ScenarioDefinition],
        messages: dict[str, dict[Language, str]],
    ) -> None:
        self._signs = {s.id: s for s in signs}
        self._signs_order = signs
        self._scenarios = {sc.id: sc for sc in scenarios}
        self._scenarios_order = scenarios
        self._messages = messages

    def list_signs(self) -> list[ScamSign]:
        """Return all 12 signs in canonical definition order."""
        return list(self._signs_order)

    def get_sign(self, sign_id: str) -> ScamSign:
        """Return a single sign by ID or raise KeyError."""
        if sign_id not in self._signs:
            raise KeyError(f"Unknown sign_id: {sign_id}")
        return self._signs[sign_id]

    def list_scenarios(self) -> list[ScenarioDefinition]:
        """Return all 6 scenarios in canonical definition order."""
        return list(self._scenarios_order)

    def get_scenario(self, scenario_id: str) -> ScenarioDefinition:
        """Return a single scenario by ID or raise KeyError."""
        if scenario_id not in self._scenarios:
            raise KeyError(f"Unknown scenario_id: {scenario_id}")
        return self._scenarios[scenario_id]

    def t(self, key: str, lang: Language, **kwargs: Any) -> str:
        """Return a localized UI message, optionally formatted with keyword arguments."""
        entry = self._messages.get(key)
        if not entry or lang not in entry:
            raise KeyError(f"Missing i18n key '{key}' for language '{lang}'")
        template = entry[lang]
        return template.format(**kwargs) if kwargs else template


def _read_yaml(path: Path) -> Any:
    if not path.exists():
        raise KnowledgeValidationError(f"Knowledge file missing: {path}")
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _require_bilingual_text(mapping: dict[Language, str], context: str) -> None:
    for lang in ("fr", "ru"):
        if not mapping.get(lang, "").strip():
            raise KnowledgeValidationError(f"Empty translation in {context} ({lang})")


def load_knowledge_base(base_dir: Path | None = None) -> KnowledgeBase:
    """Load and strictly validate signs, scenarios, and i18n YAML files."""
    root = base_dir or Path(__file__).parent
    try:
        signs_file = _SignsFile.model_validate(_read_yaml(root / "signs.yaml"))
        scenarios_file = _ScenariosFile.model_validate(_read_yaml(root / "scenarios.yaml"))
        i18n_file = _I18nFile.model_validate(_read_yaml(root / "i18n.yaml"))
    except KnowledgeValidationError:
        raise
    except Exception as exc:
        raise KnowledgeValidationError(f"Invalid knowledge YAML: {exc}") from exc

    if len(signs_file.signs) != 12:
        raise KnowledgeValidationError(f"Expected exactly 12 signs, found {len(signs_file.signs)}")
    if len(scenarios_file.scenarios) != 6:
        raise KnowledgeValidationError(
            f"Expected exactly 6 scenarios, found {len(scenarios_file.scenarios)}"
        )

    sign_ids = {s.id for s in signs_file.signs}
    scenario_ids = {sc.id for sc in scenarios_file.scenarios}
    if len(sign_ids) != 12 or len(scenario_ids) != 6:
        raise KnowledgeValidationError("Duplicate sign or scenario IDs detected.")

    for sign in signs_file.signs:
        _require_bilingual_text(sign.name, f"sign '{sign.id}' name")
        _require_bilingual_text(sign.short_explanation, f"sign '{sign.id}' short_explanation")
        _require_bilingual_text(sign.full_explanation, f"sign '{sign.id}' full_explanation")
        if sign.recommended_scenario_id not in scenario_ids:
            raise KnowledgeValidationError(
                f"Sign '{sign.id}' references unknown scenario '{sign.recommended_scenario_id}'"
            )

    covered_signs: set[str] = set()
    for sc in scenarios_file.scenarios:
        _require_bilingual_text(sc.title, f"scenario '{sc.id}' title")
        _require_bilingual_text(sc.description, f"scenario '{sc.id}' description")
        for tid in sc.target_sign_ids:
            if tid not in sign_ids:
                raise KnowledgeValidationError(
                    f"Scenario '{sc.id}' targets unknown sign '{tid}'"
                )
            covered_signs.add(tid)
        for step_idx, step in enumerate(sc.steps):
            _require_bilingual_text(
                step.speaker_message, f"scenario '{sc.id}' step {step_idx} speaker_message"
            )
            if not any(choice.is_safe for choice in step.choices):
                raise KnowledgeValidationError(
                    f"Scenario '{sc.id}' has a step without any safe choice"
                )
            for choice in step.choices:
                _require_bilingual_text(
                    choice.label, f"scenario '{sc.id}' choice '{choice.id}' label"
                )
                _require_bilingual_text(
                    choice.feedback, f"scenario '{sc.id}' choice '{choice.id}' feedback"
                )
                for mid in choice.missed_sign_ids:
                    if mid not in sign_ids:
                        raise KnowledgeValidationError(
                            f"Scenario '{sc.id}' references unknown missed sign '{mid}'"
                        )

    if covered_signs != sign_ids:
        missing = sorted(sign_ids - covered_signs)
        raise KnowledgeValidationError(
            f"Scenarios do not cover all 12 signs; missing: {missing}"
        )

    for key, translations in i18n_file.messages.items():
        if not translations.get("fr", "").strip() or not translations.get("ru", "").strip():
            raise KnowledgeValidationError(f"Incomplete i18n translations for '{key}'")

    return KnowledgeBase(signs_file.signs, scenarios_file.scenarios, i18n_file.messages)
