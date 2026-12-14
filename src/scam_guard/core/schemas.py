from typing import Literal

from pydantic import BaseModel, Field, field_validator

Language = Literal["fr", "ru"]
Platform = Literal["telegram", "max", "api"]
DetectionSource = Literal["rules", "ml", "llm"]


class ScamSign(BaseModel):
    """Canonical scam manipulation sign definition from the knowledge base."""

    id: str = Field(min_length=1)
    name: dict[Language, str]
    short_explanation: dict[Language, str]
    full_explanation: dict[Language, str]
    recommended_scenario_id: str = Field(min_length=1)


class ScamSignView(BaseModel):
    """Localized scam sign rendered by API clients such as the Mini App."""

    id: str
    name: str
    short_explanation: str
    full_explanation: str
    recommended_scenario_id: str


class DetectedSign(BaseModel):
    """Localized scam sign surfaced by the detection pipeline."""

    sign_id: str
    confidence: float = Field(ge=0.0, le=1.0)
    sources: list[DetectionSource]
    name: str
    short_explanation: str
    full_explanation: str
    recommended_scenario_id: str


class AnalyzeRequest(BaseModel):
    """Input payload for message sign analysis."""

    text: str = Field(min_length=1, max_length=10000)
    lang: Language | None = None
    user_hash: str | None = None

    @field_validator("text")
    @classmethod
    def must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("text must not be empty or whitespace-only")
        return value


class AnalyzeResult(BaseModel):
    """Result returned by the detection pipeline."""

    has_signs: bool
    detected_signs: list[DetectedSign] = Field(default_factory=list)
    neutral_summary: str | None = None
    silence: bool


class ScenarioChoice(BaseModel):
    """One interactive option in a scenario turn."""

    id: str = Field(min_length=1)
    label: dict[Language, str]
    is_safe: bool
    feedback: dict[Language, str]
    missed_sign_ids: list[str] = Field(default_factory=list)


class ScenarioStep(BaseModel):
    """One conversational turn in an educational scenario."""

    speaker_message: dict[Language, str]
    choices: list[ScenarioChoice] = Field(min_length=2)


class ScenarioDefinition(BaseModel):
    """Full bilingual interactive scenario definition."""

    id: str = Field(min_length=1)
    title: dict[Language, str]
    description: dict[Language, str]
    target_sign_ids: list[str] = Field(min_length=1)
    steps: list[ScenarioStep] = Field(min_length=3, max_length=4)


class ScenarioOverview(BaseModel):
    """Localized summary of a scenario for list views."""

    id: str
    title: str
    description: str
    target_sign_ids: list[str]
    total_steps: int


class ScenarioChoiceView(BaseModel):
    """Localized choice option rendered to the user."""

    id: str
    label: str


class ScenarioStepView(BaseModel):
    """Localized current step rendered during a simulation."""

    scenario_id: str
    step_index: int
    total_steps: int
    speaker_message: str
    choices: list[ScenarioChoiceView]


class SimulationProgress(BaseModel):
    """State and feedback returned when starting or advancing a simulation."""

    session_id: str
    completed: bool
    current_step: ScenarioStepView | None = None
    last_feedback: str | None = None
    score: int | None = None
    max_score: int | None = None
    missed_signs: list[ScamSign] = Field(default_factory=list)


class UserPreferences(BaseModel):
    """Pseudonymized user consent and preference state."""

    user_hash: str
    platform: Platform
    lang: Language = "ru"
    consent_given: bool = False
    paused: bool = False
    reminders_enabled: bool = False


class UserSettingsView(BaseModel):
    """User preferences exposed to the Telegram Mini App without pseudonymized identifiers."""

    lang: Language
    consent_given: bool
    paused: bool
    reminders_enabled: bool
