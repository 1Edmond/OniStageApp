# Scam Guard Bot Implementation Plan

> **Statut (2026-12-11) :** implémenté. Les correctifs de revue (précision des règles, Mini App Telegram en un seul message, authentification et propriété des sessions du simulateur, cooldown de groupe persistant, garde-fous sur le texte dynamique, limitation de débit API, évaluation ML hors-pli, purge TTL des sessions anonymes) sont appliqués et couverts par `pytest`.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a bilingual (French/Russian) messaging bot (Telegram + MAX-ready + Telegram Mini App + FastAPI `/api/v1/`) that helps schoolchildren spot scam signs via silent-by-default message checking and a 6-scenario training simulator backed by a shared 12-sign knowledge base and compliant with Russian 152-ФЗ privacy rules.

**Architecture:** Modular hexagonal ("API-ready") Python monolith where `core/` owns strict Pydantic schemas, YAML knowledge validation, a 3-stage hybrid detector (`RuleDetector` + local `MLDetector` + optional `OptionalLLMDetector` behind `PIIScrubber` and `GuardrailFilter`), `SimulatorEngine`, `PrivacyCrypto`/`PrivacyLogFilter`, and `ScamGuardService`. Thin adapters (`adapters/telegram`, `adapters/max`, `adapters/http` + `webapp/`, `adapters/storage`, `adapters/scheduler.py`) translate transport events into `ScamGuardService` calls without duplicating dialog or business logic.

**Tech Stack:** Python >=3.12, Pydantic v2, `pydantic-settings`, PyYAML, `scikit-learn` + `joblib`, `cryptography` (Fernet + HKDF), `aiogram` v3, `FastAPI`, `uvicorn`, `aiosqlite`, `httpx`, `pytest`, `pytest-asyncio`, Docker (`python:3.12-slim`).

**Spec:** `docs/superpowers/specs/2026-12-11-scam-guard-bot-design.md`

---

## Global Constraints

- Python `>=3.12` (local dev and Docker `python:3.12-slim` multi-stage image running as non-root user `scamguard`).
- Bilingual support (`fr` and `ru`) across all UI texts (`i18n.yaml`), all 12 signs (`signs.yaml`), all 6 scenarios (`scenarios.yaml`), and detection rules/ML dataset.
- Shared knowledge base must contain **exact counts**: 12 unique signs in `signs.yaml` and 6 unique scenarios in `scenarios.yaml` (3–4 turns each), with full referential integrity and complete coverage of all 12 signs.
- Message checking is opt-in (explicit consent), silent by default (`silence=True` when no sign reaches `DETECTION_THRESHOLD = 0.55`), and displays at most 4 signs per alert sorted by descending confidence.
- Output posture & guardrails: never assert « c'est une arnaque » / « это мошенничество » / « это обман »; never request codes, passwords, or payments; strictly exclude victim support and incident reporting (no police/bank/parent/school reporting or account-blocking instructions).
- 152-ФЗ privacy: zero message text stored in SQLite or emitted in logs; user identifiers stored exclusively as `HMAC-SHA256(PRIVACY_SECRET_SALT, f"{platform}:{raw_user_id}")`; `encrypted_chat_id` (Fernet) stored only when `reminders_enabled = 1` and immediately set to `NULL` when reminders are disabled or user data is deleted.
- LLM stage (`OptionalLLMDetector`) is disabled by default (`LLM_ENABLED=false`), enforces `PIIScrubber` before any external HTTP call, uses a 5s timeout, and degrades silently to Rules + ML on error.
- All automated tests (`pytest`) must run 100% offline with mocked network/bot transports.

## Review Focus

1. **Missing or empty `PRIVACY_SECRET_SALT` at runtime startup:** `Settings.validate_runtime()` must fail fast with a clear `ValueError` instead of falling back to an insecure default salt (pinned in **Task 1**).
2. **Benign FR/RU school messages and edge inputs:** empty strings, whitespace-only, emoji-only, >4000-character messages, and mixed Cyrillic/Latin homoglyphs must never crash `RuleDetector`/`MLDetector`/`DetectionPipeline`, and normal school chat must return `silence=True` (pinned in **Task 4** & **Task 5**).
3. **152-ФЗ privacy guarantees end-to-end:** analyzed message text and raw PII (phone/email/card/`@username`) must never appear in SQLite rows or captured logs; disabling reminders must immediately null `encrypted_chat_id`; `delete_user_data()` must wipe both `users` and `simulation_sessions` (pinned in **Task 3** & **Task 6**).
4. **LLM failure/timeout/PII leakage and unsafe output phrasing:** LLM timeout (>5s), HTTP 500, or malformed JSON must fall back cleanly to Rules + ML; PII must be scrubbed before `httpx` dispatch; `GuardrailFilter` must replace forbidden verdicts, code/payment asks, or victim-support/reporting phrases in FR and RU with a safe template (pinned in **Task 4** & **Task 5**).
5. **Consent, cooldown, auth, and simulator boundaries:** unconsented or paused users receive silence on passive messages; group alerts are suppressed within the 60s per-chat cooldown; tampered/expired Telegram `initData` returns HTTP `401`; submitting an answer to an unknown or already completed simulation session raises a clean domain/HTTP error (pinned in **Task 6**, **Task 7**, and **Task 9**).

---

## File Structure

- `pyproject.toml` — Package metadata, dependencies (`pydantic`, `aiogram`, `fastapi`, `scikit-learn`, `aiosqlite`, `cryptography`, `httpx`, `pyyaml`), and `pytest` config.
- `.env.example` — Documented environment variables for local and Docker runs.
- `src/scam_guard/__init__.py` — Package marker.
- `src/scam_guard/config.py` — `Settings` (`pydantic-settings`) and `validate_runtime()`.
- `src/scam_guard/core/__init__.py` — Core package marker.
- `src/scam_guard/core/schemas.py` — Strict Pydantic DTOs shared across core, bots, and FastAPI.
- `src/scam_guard/core/knowledge/__init__.py` — Exports `KnowledgeBase`, `KnowledgeValidationError`, `load_knowledge_base`.
- `src/scam_guard/core/knowledge/signs.yaml` — Canonical 12 scam signs in FR & RU.
- `src/scam_guard/core/knowledge/scenarios.yaml` — 6 interactive multi-turn scenarios covering all 12 signs in FR & RU.
- `src/scam_guard/core/knowledge/i18n.yaml` — Bilingual UI strings, neutral templates, and privacy notices.
- `src/scam_guard/core/knowledge/loader.py` — YAML loader + strict Pydantic/referential validator.
- `src/scam_guard/core/privacy/__init__.py` — Exports `PrivacyCrypto`, `PrivacyLogFilter`.
- `src/scam_guard/core/privacy/crypto.py` — HMAC-SHA256 `hash_user_id` and HKDF+Fernet `encrypt_chat_id`/`decrypt_chat_id`.
- `src/scam_guard/core/privacy/logging.py` — `PrivacyLogFilter` scrubbing PII, tokens, and user text from log records.
- `src/scam_guard/adapters/__init__.py` — Adapters package marker.
- `src/scam_guard/adapters/storage/__init__.py` — Exports `SQLiteRepository`.
- `src/scam_guard/adapters/storage/sqlite_repo.py` — Async SQLite repository matching the exact 152-ФЗ schema.
- `src/scam_guard/core/detection/__init__.py` — Exports `DetectionPipeline`.
- `src/scam_guard/core/detection/rules.py` — Deterministic FR/RU heuristic rules for all 12 signs.
- `src/scam_guard/core/detection/pii.py` — `PIIScrubber` masking phones, emails, cards, usernames, URL tokens.
- `src/scam_guard/core/detection/guardrails.py` — `GuardrailFilter` blocking verdicts, code asks, and out-of-scope content.
- `src/scam_guard/core/detection/dataset.json` — Labeled bilingual FR+RU dataset (12 signs + benign school messages).
- `src/scam_guard/core/detection/train_ml.py` — Trains and serializes the scikit-learn TF-IDF + LogisticRegression `.joblib` model.
- `src/scam_guard/core/detection/ml_model.py` — Loads and runs local `.joblib` multi-label predictions.
- `src/scam_guard/core/detection/llm.py` — Optional OpenAI/Ollama-compatible async detector with `PIIScrubber` and 5s timeout.
- `src/scam_guard/core/detection/pipeline.py` — Combines Rules + ML + optional LLM, applies threshold `0.55` and `GuardrailFilter`.
- `src/scam_guard/core/simulator/__init__.py` — Exports `SimulatorEngine`.
- `src/scam_guard/core/simulator/engine.py` — Stateful 6-scenario runner computing score and deduplicated missed signs.
- `src/scam_guard/core/service.py` — `ScamGuardService` facade used by bots, scheduler, and FastAPI.
- `src/scam_guard/adapters/base.py` — `IncomingEvent`, `OutgoingReply`, `InlineButton`, and `MessengerAdapter` protocol.
- `src/scam_guard/adapters/router.py` — Platform-agnostic conversational state/callback router shared by Telegram & MAX.
- `src/scam_guard/adapters/telegram/__init__.py` — Exports `TelegramAdapter`.
- `src/scam_guard/adapters/telegram/adapter.py` — `aiogram` v3 bot mapping updates/callbacks/Mini App button to `EventRouter`.
- `src/scam_guard/adapters/scheduler.py` — Periodic opt-in weekly reminder dispatcher.
- `src/scam_guard/adapters/max/__init__.py` — Exports `MaxAdapter`.
- `src/scam_guard/adapters/max/client.py` — `httpx` async client for MAX Bot API.
- `src/scam_guard/adapters/max/adapter.py` — `MessengerAdapter` implementation for MAX reusing `EventRouter`.
- `src/scam_guard/adapters/http/__init__.py` — Exports `create_app`.
- `src/scam_guard/adapters/http/auth.py` — Telegram WebApp `initData` HMAC-SHA256 verification.
- `src/scam_guard/adapters/http/routes.py` — FastAPI `/api/v1/*` routes.
- `src/scam_guard/adapters/http/app.py` — FastAPI factory serving `/api/v1/*` and static `webapp/`.
- `src/scam_guard/webapp/index.html` — Telegram Mini App markup (3 tabs: Simulator, Check text, 12 Signs).
- `src/scam_guard/webapp/styles.css` — Telegram `themeParams`-adaptive CSS.
- `src/scam_guard/webapp/app.js` — Vanilla JS client calling `/api/v1/*` with `X-Telegram-Init-Data`.
- `src/scam_guard/main.py` — Unified entrypoint running FastAPI + conditional Telegram/MAX adapters + scheduler.
- `Dockerfile` — Multi-stage `python:3.12-slim` image training `.joblib` at build and running as non-root `scamguard`.
- `docker-compose.yml` — `scam-guard` service + `./data` volume + optional `--profile llm` `ollama` service.
- `README.md` — Setup, local testing, Docker deployment, and HTTPS exposure guide for Telegram WebApp.
- `tests/` — Offline `pytest` test suite covering every component and Review Focus edge case.

---

### Task 1: Project Scaffolding, Configuration & Core Schemas

**Files:**
- Create: `pyproject.toml`
- Create: `.env.example`
- Create: `src/scam_guard/__init__.py`
- Create: `src/scam_guard/config.py`
- Create: `src/scam_guard/core/__init__.py`
- Create: `src/scam_guard/core/schemas.py`
- Test: `tests/test_config_and_schemas.py`

**Interfaces:**
- Consumes: none (root foundation)
- Produces:
  - `Settings` (`src/scam_guard/config.py`) with `validate_runtime() -> None`
  - `Language = Literal["fr", "ru"]`, `Platform = Literal["telegram", "max", "api"]`, `DetectionSource = Literal["rules", "ml", "llm"]`
  - `ScamSign`, `DetectedSign`, `AnalyzeRequest`, `AnalyzeResult`, `ScenarioChoice`, `ScenarioStep`, `ScenarioDefinition`, `ScenarioOverview`, `ScenarioChoiceView`, `ScenarioStepView`, `SimulationProgress`, `UserPreferences` (`src/scam_guard/core/schemas.py`)

- [ ] **Step 1: Create `pyproject.toml`, `.env.example`, package markers, and failing test**

Create `pyproject.toml`:

```toml
[build-system]
requires = ["setuptools>=69.0"]
build-backend = "setuptools.build_meta"

[project]
name = "scam-guard"
version = "0.1.0"
description = "Bilingual (FR/RU) educational scam-sign detection bot and simulator for schoolchildren"
readme = "README.md"
requires-python = ">=3.12"
dependencies = [
  "aiogram>=3.10,<4.0",
  "aiosqlite>=0.20,<1.0",
  "cryptography>=42.0,<45.0",
  "fastapi>=0.115,<1.0",
  "httpx>=0.27,<1.0",
  "joblib>=1.4,<2.0",
  "pydantic>=2.8,<3.0",
  "pydantic-settings>=2.4,<3.0",
  "pyyaml>=6.0,<7.0",
  "scikit-learn>=1.5,<2.0",
  "uvicorn>=0.30,<1.0",
]

[project.optional-dependencies]
dev = [
  "pytest>=8.3,<9.0",
  "pytest-asyncio>=0.24,<1.0",
  "ruff>=0.6,<1.0",
]

[tool.setuptools.packages.find]
where = ["src"]

[tool.setuptools.package-data]
scam_guard = [
  "core/knowledge/*.yaml",
  "core/detection/*.json",
  "core/detection/*.joblib",
  "webapp/*",
]

[tool.pytest.ini_options]
testpaths = ["tests"]
asyncio_mode = "auto"
```

Create `.env.example`:

```env
APP_ENV=development
HOST=0.0.0.0
PORT=8000

# Mandatory 152-FZ privacy secret (generate >= 32 random chars for production)
PRIVACY_SECRET_SALT=change-me-use-a-long-random-secret-salt
PRIVACY_ENCRYPTION_KEY=

# SQLite storage path
DATABASE_PATH=./data/scam_guard.db

# Optional bot tokens (leave empty to run API + Mini App only)
TELEGRAM_BOT_TOKEN=
WEBAPP_PUBLIC_URL=
MAX_BOT_TOKEN=
MAX_API_BASE_URL=https://platform-api.max.ru

# Detection thresholds & ML artifact
DETECTION_THRESHOLD=0.55
ML_MODEL_PATH=src/scam_guard/core/detection/model.joblib
GROUP_COOLDOWN_SECONDS=60

# Optional LLM layer (disabled by default; PII is always scrubbed before calls)
LLM_ENABLED=false
LLM_BASE_URL=http://localhost:11434/v1
LLM_MODEL=qwen2.5:3b
LLM_API_KEY=
LLM_TIMEOUT_SECONDS=5.0

# Allow unauthenticated local Mini App testing only when true
ALLOW_ANONYMOUS_WEBAPP=false
```

Create `src/scam_guard/__init__.py` and `src/scam_guard/core/__init__.py` (empty files or `__version__ = "0.1.0"`).

Write `tests/test_config_and_schemas.py`:

```python
import pytest
from pydantic import ValidationError

from scam_guard.config import Settings
from scam_guard.core.schemas import (
    AnalyzeRequest,
    AnalyzeResult,
    DetectedSign,
    UserPreferences,
)


def test_settings_fails_fast_when_salt_missing():
    settings = Settings(privacy_secret_salt="", _env_file=None)
    with pytest.raises(ValueError, match="PRIVACY_SECRET_SALT"):
        settings.validate_runtime()


def test_settings_accepts_valid_salt():
    settings = Settings(privacy_secret_salt="super-secret-salt-value-1234", _env_file=None)
    settings.validate_runtime()
    assert settings.detection_threshold == 0.55
    assert settings.llm_enabled is False


def test_analyze_request_rejects_blank_text():
    with pytest.raises(ValidationError):
        AnalyzeRequest(text="   ")


def test_analyze_result_and_user_preferences_validation():
    sign = DetectedSign(
        sign_id="false_urgency",
        confidence=0.82,
        sources=["rules"],
        name="Fausse urgence",
        short_explanation="Pression temporelle.",
        full_explanation="Explication complète.",
        recommended_scenario_id="fake_support_block",
    )
    res = AnalyzeResult(
        has_signs=True,
        detected_signs=[sign],
        neutral_summary="1 signe repéré.",
        silence=False,
    )
    assert res.detected_signs[0].confidence == 0.82

    prefs = UserPreferences(
        user_hash="abc123",
        platform="telegram",
        lang="fr",
        consent_given=True,
        paused=False,
        reminders_enabled=False,
    )
    assert prefs.lang == "fr"
```

- [ ] **Step 2: Install editable package in local environment and verify test fails**

Run: `pip install -e ".[dev]"` and `pytest tests/test_config_and_schemas.py -v`
Expected: `ModuleNotFoundError: No module named 'scam_guard.config'`

- [ ] **Step 3: Implement `src/scam_guard/config.py` and `src/scam_guard/core/schemas.py`**

Create `src/scam_guard/config.py`:

```python
from pathlib import Path
from typing import Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = Field(default="development")
    host: str = Field(default="0.0.0.0")
    port: int = Field(default=8000, ge=1, le=65535)

    privacy_secret_salt: str = Field(default="")
    privacy_encryption_key: Optional[str] = Field(default=None)

    database_path: Path = Field(default=Path("./data/scam_guard.db"))

    telegram_bot_token: Optional[str] = Field(default=None)
    webapp_public_url: Optional[str] = Field(default=None)
    max_bot_token: Optional[str] = Field(default=None)
    max_api_base_url: str = Field(default="https://platform-api.max.ru")

    detection_threshold: float = Field(default=0.55, ge=0.1, le=0.95)
    ml_model_path: Path = Field(default=Path("src/scam_guard/core/detection/model.joblib"))
    group_cooldown_seconds: int = Field(default=60, ge=0)

    llm_enabled: bool = Field(default=False)
    llm_base_url: str = Field(default="http://localhost:11434/v1")
    llm_model: str = Field(default="qwen2.5:3b")
    llm_api_key: Optional[str] = Field(default=None)
    llm_timeout_seconds: float = Field(default=5.0, gt=0.5, le=30.0)

    allow_anonymous_webapp: bool = Field(default=False)

    def validate_runtime(self) -> None:
        if not self.privacy_secret_salt or not self.privacy_secret_salt.strip():
            raise ValueError("PRIVACY_SECRET_SALT must be set and non-empty for 152-FZ pseudonymization.")
        if self.app_env == "production" and "change-me" in self.privacy_secret_salt:
            raise ValueError("PRIVACY_SECRET_SALT must not use the default placeholder in production.")
```

Create `src/scam_guard/core/schemas.py`:

```python
from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator

Language = Literal["fr", "ru"]
Platform = Literal["telegram", "max", "api"]
DetectionSource = Literal["rules", "ml", "llm"]


class ScamSign(BaseModel):
    id: str = Field(min_length=1)
    name: dict[Language, str]
    short_explanation: dict[Language, str]
    full_explanation: dict[Language, str]
    recommended_scenario_id: str = Field(min_length=1)


class DetectedSign(BaseModel):
    sign_id: str
    confidence: float = Field(ge=0.0, le=1.0)
    sources: list[DetectionSource]
    name: str
    short_explanation: str
    full_explanation: str
    recommended_scenario_id: str


class AnalyzeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=10000)
    lang: Optional[Language] = None
    user_hash: Optional[str] = None

    @field_validator("text")
    @classmethod
    def must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("text must not be empty or whitespace-only")
        return value


class AnalyzeResult(BaseModel):
    has_signs: bool
    detected_signs: list[DetectedSign] = Field(default_factory=list)
    neutral_summary: Optional[str] = None
    silence: bool


class ScenarioChoice(BaseModel):
    id: str = Field(min_length=1)
    label: dict[Language, str]
    is_safe: bool
    feedback: dict[Language, str]
    missed_sign_ids: list[str] = Field(default_factory=list)


class ScenarioStep(BaseModel):
    speaker_message: dict[Language, str]
    choices: list[ScenarioChoice] = Field(min_length=2)


class ScenarioDefinition(BaseModel):
    id: str = Field(min_length=1)
    title: dict[Language, str]
    description: dict[Language, str]
    target_sign_ids: list[str] = Field(min_length=1)
    steps: list[ScenarioStep] = Field(min_length=3, max_length=4)


class ScenarioOverview(BaseModel):
    id: str
    title: str
    description: str
    target_sign_ids: list[str]
    total_steps: int


class ScenarioChoiceView(BaseModel):
    id: str
    label: str


class ScenarioStepView(BaseModel):
    scenario_id: str
    step_index: int
    total_steps: int
    speaker_message: str
    choices: list[ScenarioChoiceView]


class SimulationProgress(BaseModel):
    session_id: str
    completed: bool
    current_step: Optional[ScenarioStepView] = None
    last_feedback: Optional[str] = None
    score: Optional[int] = None
    max_score: Optional[int] = None
    missed_signs: list[ScamSign] = Field(default_factory=list)


class UserPreferences(BaseModel):
    user_hash: str
    platform: Platform
    lang: Language = "ru"
    consent_given: bool = False
    paused: bool = False
    reminders_enabled: bool = False
```

- [ ] **Step 4: Run tests and verify pass**

Run: `pytest tests/test_config_and_schemas.py -v`
Expected: `4 passed`

- [ ] **Step 5: Commit**

```bash
git add pyproject.toml .env.example src/scam_guard/__init__.py src/scam_guard/config.py src/scam_guard/core/__init__.py src/scam_guard/core/schemas.py tests/test_config_and_schemas.py
git commit -m "feat: add project config, packaging, and core Pydantic schemas"
```

---

### Task 2: Shared Knowledge Base (12 Signs, 6 Scenarios & FR/RU i18n)

**Files:**
- Create: `src/scam_guard/core/knowledge/__init__.py`
- Create: `src/scam_guard/core/knowledge/signs.yaml`
- Create: `src/scam_guard/core/knowledge/scenarios.yaml`
- Create: `src/scam_guard/core/knowledge/i18n.yaml`
- Create: `src/scam_guard/core/knowledge/loader.py`
- Test: `tests/test_knowledge.py`

**Interfaces:**
- Consumes: `Language`, `ScamSign`, `ScenarioDefinition` (`core/schemas.py`)
- Produces:
  - `KnowledgeValidationError(ValueError)`
  - `KnowledgeBase` with methods `get_sign(sign_id: str) -> ScamSign`, `list_signs() -> list[ScamSign]`, `get_scenario(scenario_id: str) -> ScenarioDefinition`, `list_scenarios() -> list[ScenarioDefinition]`, `t(key: str, lang: Language, **kwargs) -> str`
  - `load_knowledge_base(base_dir: Optional[Path] = None) -> KnowledgeBase`

- [ ] **Step 1: Write the failing test in `tests/test_knowledge.py`**

```python
from pathlib import Path
import shutil
import yaml
import pytest

from scam_guard.core.knowledge.loader import KnowledgeValidationError, load_knowledge_base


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

    covered_signs = set()
    for sc in scenarios:
        assert sc.title["fr"].strip() and sc.title["ru"].strip()
        assert 3 <= len(sc.steps) <= 4
        covered_signs.update(sc.target_sign_ids)
        for step in sc.steps:
            assert any(c.is_safe for c in step.choices)
            for choice in step.choices:
                for mid in choice.missed_sign_ids:
                    assert mid in sign_ids

    assert covered_signs == sign_ids
    assert kb.t("welcome_title", "fr")
    assert kb.t("welcome_title", "ru")


def test_knowledge_loader_rejects_wrong_sign_count(tmp_path: Path):
    src_dir = Path("src/scam_guard/core/knowledge")
    for fname in ("signs.yaml", "scenarios.yaml", "i18n.yaml"):
        shutil.copy(src_dir / fname, tmp_path / fname)

    data = yaml.safe_load((tmp_path / "signs.yaml").read_text(encoding="utf-8"))
    data["signs"] = data["signs"][:11]
    (tmp_path / "signs.yaml").write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")

    with pytest.raises(KnowledgeValidationError, match="12"):
        load_knowledge_base(tmp_path)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_knowledge.py -v`
Expected: `ModuleNotFoundError: No module named 'scam_guard.core.knowledge.loader'`

- [ ] **Step 3: Create `signs.yaml`, `scenarios.yaml`, `i18n.yaml`, and `loader.py`**

Create `src/scam_guard/core/knowledge/signs.yaml` containing all 12 signs from spec Section 3.2 (`false_urgency`, `code_or_password_request`, `suspicious_link`, `unrealistic_reward`, `authority_impersonation`, `friend_in_trouble`, `payment_or_card_request`, `secrecy_pressure`, `emotional_manipulation`, `personal_data_harvesting`, `channel_switch`, `too_good_job_or_task`), each with `name`, `short_explanation`, `full_explanation` in `fr` and `ru`, and `recommended_scenario_id`. Ensure **zero** victim-support or incident-reporting wording (no "police", "report to parents/school", "block your card", "это мошенничество", "c'est une arnaque"). Focus purely on explaining the manipulation technique and neutral critical-thinking reflection (e.g., "Prends le temps de vérifier par un autre moyen").

Create `src/scam_guard/core/knowledge/scenarios.yaml` containing the 6 scenarios from spec Section 3.3 (`free_game_gift`, `fake_support_block`, `friend_urgent_transfer`, `fake_school_admin`, `easy_money_job`, `secret_blackmail`), each with 3 realistic schoolchild-oriented dialogue steps in `fr` and `ru`, 3 choices per step (1 safe choice with `is_safe: true`, 2 risky choices with `is_safe: false` and relevant `missed_sign_ids`), covering all 12 signs across `target_sign_ids`.

Create `src/scam_guard/core/knowledge/i18n.yaml` containing `fr` and `ru` strings for:
- `welcome_title`, `consent_prompt`, `btn_activate`, `consent_saved`
- `menu_train`, `menu_signs`, `menu_miniapp`, `menu_settings`
- `alert_header` (`⚠️ ... {count} ...`), `alert_btn_details`, `alert_btn_practice`, `alert_fallback_safe`
- `settings_title`, `btn_pause`, `btn_resume`, `btn_reminders_on`, `btn_reminders_off`, `btn_lang`, `btn_my_data`, `btn_delete_data`, `data_deleted`, `my_data_summary`
- `sim_choose_scenario`, `sim_score_summary`, `sim_missed_header`, `sim_perfect`, `reminder_message`

Create `src/scam_guard/core/knowledge/loader.py`:

```python
from pathlib import Path
from typing import Any, Optional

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
        return list(self._signs_order)

    def get_sign(self, sign_id: str) -> ScamSign:
        if sign_id not in self._signs:
            raise KeyError(f"Unknown sign_id: {sign_id}")
        return self._signs[sign_id]

    def list_scenarios(self) -> list[ScenarioDefinition]:
        return list(self._scenarios_order)

    def get_scenario(self, scenario_id: str) -> ScenarioDefinition:
        if scenario_id not in self._scenarios:
            raise KeyError(f"Unknown scenario_id: {scenario_id}")
        return self._scenarios[scenario_id]

    def t(self, key: str, lang: Language, **kwargs: Any) -> str:
        entry = self._messages.get(key)
        if not entry or lang not in entry:
            raise KeyError(f"Missing i18n key '{key}' for language '{lang}'")
        template = entry[lang]
        return template.format(**kwargs) if kwargs else template


def _read_yaml(path: Path) -> Any:
    if not path.exists():
        raise KnowledgeValidationError(f"Knowledge file missing: {path}")
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def load_knowledge_base(base_dir: Optional[Path] = None) -> KnowledgeBase:
    root = base_dir or Path(__file__).parent
    try:
        signs_file = _SignsFile.model_validate(_read_yaml(root / "signs.yaml"))
        scenarios_file = _ScenariosFile.model_validate(_read_yaml(root / "scenarios.yaml"))
        i18n_file = _I18nFile.model_validate(_read_yaml(root / "i18n.yaml"))
    except Exception as exc:
        raise KnowledgeValidationError(f"Invalid knowledge YAML: {exc}") from exc

    if len(signs_file.signs) != 12:
        raise KnowledgeValidationError(f"Expected exactly 12 signs, found {len(signs_file.signs)}")
    if len(scenarios_file.scenarios) != 6:
        raise KnowledgeValidationError(f"Expected exactly 6 scenarios, found {len(scenarios_file.scenarios)}")

    sign_ids = {s.id for s in signs_file.signs}
    scenario_ids = {sc.id for sc in scenarios_file.scenarios}
    if len(sign_ids) != 12 or len(scenario_ids) != 6:
        raise KnowledgeValidationError("Duplicate sign or scenario IDs detected.")

    for sign in signs_file.signs:
        for lang in ("fr", "ru"):
            if not sign.name[lang].strip() or not sign.short_explanation[lang].strip() or not sign.full_explanation[lang].strip():
                raise KnowledgeValidationError(f"Empty translation in sign '{sign.id}' ({lang})")
        if sign.recommended_scenario_id not in scenario_ids:
            raise KnowledgeValidationError(f"Sign '{sign.id}' references unknown scenario '{sign.recommended_scenario_id}'")

    covered_signs: set[str] = set()
    for sc in scenarios_file.scenarios:
        for tid in sc.target_sign_ids:
            if tid not in sign_ids:
                raise KnowledgeValidationError(f"Scenario '{sc.id}' targets unknown sign '{tid}'")
            covered_signs.add(tid)
        for step in sc.steps:
            if not any(choice.is_safe for choice in step.choices):
                raise KnowledgeValidationError(f"Scenario '{sc.id}' has a step without any safe choice")
            for choice in step.choices:
                for mid in choice.missed_sign_ids:
                    if mid not in sign_ids:
                        raise KnowledgeValidationError(f"Scenario '{sc.id}' references unknown missed sign '{mid}'")

    if covered_signs != sign_ids:
        missing = sorted(sign_ids - covered_signs)
        raise KnowledgeValidationError(f"Scenarios do not cover all 12 signs; missing: {missing}")

    for key, translations in i18n_file.messages.items():
        if not translations.get("fr", "").strip() or not translations.get("ru", "").strip():
            raise KnowledgeValidationError(f"Incomplete i18n translations for '{key}'")

    return KnowledgeBase(signs_file.signs, scenarios_file.scenarios, i18n_file.messages)
```

Create `src/scam_guard/core/knowledge/__init__.py` exporting `KnowledgeBase`, `KnowledgeValidationError`, `load_knowledge_base`.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_knowledge.py -v`
Expected: `2 passed`

- [ ] **Step 5: Commit**

```bash
git add src/scam_guard/core/knowledge/ tests/test_knowledge.py
git commit -m "feat: add shared 12-sign and 6-scenario bilingual knowledge base"
```

---

### Task 3: Privacy Module (152-ФЗ Crypto, Log Filter) & SQLite Repository

**Files:**
- Create: `src/scam_guard/core/privacy/__init__.py`
- Create: `src/scam_guard/core/privacy/crypto.py`
- Create: `src/scam_guard/core/privacy/logging.py`
- Create: `src/scam_guard/adapters/__init__.py`
- Create: `src/scam_guard/adapters/storage/__init__.py`
- Create: `src/scam_guard/adapters/storage/sqlite_repo.py`
- Test: `tests/test_privacy.py`

**Interfaces:**
- Consumes: `Language`, `Platform`, `UserPreferences` (`core/schemas.py`)
- Produces:
  - `PrivacyCrypto(secret_salt: str, encryption_key: Optional[str] = None)`:
    - `hash_user_id(platform: Platform, raw_user_id: str) -> str`
    - `encrypt_chat_id(raw_chat_id: str) -> str`
    - `decrypt_chat_id(token: str) -> str`
  - `PrivacyLogFilter(logging.Filter)`
  - `SimulationSessionRecord` (Pydantic/dataclass: `session_id`, `user_hash`, `scenario_id`, `lang`, `current_step`, `score`, `missed_sign_ids`, `completed`)
  - `SQLiteRepository(db_path: Path)`:
    - `async def init() -> None`
    - `async def get_user(user_hash: str) -> Optional[UserPreferences]`
    - `async def upsert_user(prefs: UserPreferences) -> None`
    - `async def set_reminders(user_hash: str, enabled: bool, encrypted_chat_id: Optional[str]) -> None`
    - `async def list_due_reminders(older_than_iso: str) -> list[tuple[str, Language, str]]`
    - `async def mark_reminder_sent(user_hash: str, sent_at_iso: str) -> None`
    - `async def delete_user_data(user_hash: str) -> None`
    - `async def save_simulation_session(record: SimulationSessionRecord) -> None`
    - `async def get_simulation_session(session_id: str) -> Optional[SimulationSessionRecord]`

- [ ] **Step 1: Write failing tests in `tests/test_privacy.py`**

```python
import logging
import sqlite3
from pathlib import Path
import pytest

from scam_guard.core.privacy.crypto import PrivacyCrypto
from scam_guard.core.privacy.logging import PrivacyLogFilter
from scam_guard.core.schemas import UserPreferences
from scam_guard.adapters.storage.sqlite_repo import SimulationSessionRecord, SQLiteRepository


def test_hmac_and_fernet_roundtrip():
    crypto = PrivacyCrypto(secret_salt="test-salt-152fz")
    h1 = crypto.hash_user_id("telegram", "123456789")
    h2 = crypto.hash_user_id("telegram", "123456789")
    h3 = crypto.hash_user_id("max", "123456789")
    assert h1 == h2
    assert h1 != h3
    assert "123456789" not in h1

    enc = crypto.encrypt_chat_id("987654321")
    assert "987654321" not in enc
    assert crypto.decrypt_chat_id(enc) == "987654321"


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


@pytest.mark.asyncio
async def test_sqlite_152fz_reminders_nulling_and_full_delete(tmp_path: Path):
    db_path = tmp_path / "test.db"
    repo = SQLiteRepository(db_path)
    await repo.init()
    crypto = PrivacyCrypto(secret_salt="test-salt")
    u_hash = crypto.hash_user_id("telegram", "42")

    await repo.upsert_user(UserPreferences(user_hash=u_hash, platform="telegram", lang="fr", consent_given=True))
    enc_chat = crypto.encrypt_chat_id("42")
    await repo.set_reminders(u_hash, True, enc_chat)

    due = await repo.list_due_reminders("2099-01-01T00:00:00+00:00")
    assert len(due) == 1 and due[0][0] == u_hash

    await repo.set_reminders(u_hash, False, None)
    with sqlite3.connect(db_path) as conn:
        row = conn.execute("SELECT reminders_enabled, encrypted_chat_id FROM users WHERE user_hash = ?", (u_hash,)).fetchone()
        assert row == (0, None)

    await repo.save_simulation_session(
        SimulationSessionRecord(
            session_id="sess-1",
            user_hash=u_hash,
            scenario_id="free_game_gift",
            lang="fr",
            current_step=1,
            score=1,
            missed_sign_ids=[],
            completed=False,
        )
    )
    await repo.delete_user_data(u_hash)
    assert await repo.get_user(u_hash) is None
    assert await repo.get_simulation_session("sess-1") is None
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_privacy.py -v`
Expected: `ModuleNotFoundError`

- [ ] **Step 3: Implement `crypto.py`, `logging.py`, and `sqlite_repo.py`**

Create `src/scam_guard/core/privacy/crypto.py`:

```python
import base64
import hashlib
import hmac
from typing import Optional

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from scam_guard.core.schemas import Platform


class PrivacyCrypto:
    def __init__(self, secret_salt: str, encryption_key: Optional[str] = None) -> None:
        if not secret_salt:
            raise ValueError("secret_salt is required")
        self._salt = secret_salt.encode("utf-8")
        if encryption_key and encryption_key.strip():
            raw_key = encryption_key.strip().encode("utf-8")
            self._fernet = Fernet(raw_key)
        else:
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b"scam-guard-152fz-fernet",
                info=b"chat-id-encryption",
            )
            derived = base64.urlsafe_b64encode(hkdf.derive(self._salt))
            self._fernet = Fernet(derived)

    def hash_user_id(self, platform: Platform, raw_user_id: str) -> str:
        payload = f"{platform}:{raw_user_id}".encode("utf-8")
        return hmac.new(self._salt, payload, hashlib.sha256).hexdigest()

    def encrypt_chat_id(self, raw_chat_id: str) -> str:
        return self._fernet.encrypt(raw_chat_id.encode("utf-8")).decode("ascii")

    def decrypt_chat_id(self, token: str) -> str:
        return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
```

Create `src/scam_guard/core/privacy/logging.py`:

```python
import logging
import re

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(?:\+?\d[\d\s\-()]{7,}\d)")
_KV_ID_RE = re.compile(r"(?i)\b(chat_id|user_id|raw_user_id|raw_chat_id|text|message)\s*[:=]\s*(?:'[^']*'|\"[^\"]*\"|\S+)")


class PrivacyLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        rendered = record.getMessage()
        sanitized = _EMAIL_RE.sub("[EMAIL]", rendered)
        sanitized = _KV_ID_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", sanitized)
        sanitized = _PHONE_RE.sub("[PHONE]", sanitized)
        record.msg = sanitized
        record.args = ()
        return True
```

Create `src/scam_guard/adapters/storage/sqlite_repo.py` using the exact SQL DDL from Spec Section 6 (`users` and `simulation_sessions`), implementing all methods listed in `Interfaces`. Ensure `db_path.parent.mkdir(parents=True, exist_ok=True)` in `init()`, ISO-8601 UTC timestamps via `datetime.now(timezone.utc).isoformat()`, `set_reminders` forcing `encrypted_chat_id = NULL` whenever `enabled=False`, and `delete_user_data` deleting from both `simulation_sessions` and `users` inside one commit.

Create `src/scam_guard/core/privacy/__init__.py`, `src/scam_guard/adapters/__init__.py`, and `src/scam_guard/adapters/storage/__init__.py`.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_privacy.py -v`
Expected: `3 passed`

- [ ] **Step 5: Commit**

```bash
git add src/scam_guard/core/privacy/ src/scam_guard/adapters/ tests/test_privacy.py
git commit -m "feat: add 152-FZ privacy crypto, log filter, and SQLite repository"
```

---

### Task 4: Rule Detector, PII Scrubber & Output Guardrails

**Files:**
- Create: `src/scam_guard/core/detection/__init__.py`
- Create: `src/scam_guard/core/detection/rules.py`
- Create: `src/scam_guard/core/detection/pii.py`
- Create: `src/scam_guard/core/detection/guardrails.py`
- Test: `tests/test_rules_and_guardrails.py`

**Interfaces:**
- Consumes: `Language` (`core/schemas.py`)
- Produces:
  - `RuleDetector`: `score(text: str) -> dict[str, float]`
  - `PIIScrubber`: `scrub(text: str) -> str`
  - `GuardrailFilter`: `is_safe(text: str) -> bool`, `validate_and_sanitize(text: str, fallback: str, lang: Language) -> str`

- [ ] **Step 1: Write failing tests in `tests/test_rules_and_guardrails.py`**

```python
import pytest

from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.pii import PIIScrubber
from scam_guard.core.detection.rules import RuleDetector


@pytest.mark.parametrize(
    ("text", "expected_sign"),
    [
        ("Urgent ! Ton compte expire dans 5 minutes, clique vite !", "false_urgency"),
        ("Срочно! Осталось 10 минут до блокировки!", "false_urgency"),
        ("Envoie le code SMS que tu viens de recevoir", "code_or_password_request"),
        ("Пришли код из СМС или пароль от аккаунта", "code_or_password_request"),
        ("Connecte-toi sur http://bit.ly/free-robux-now", "suspicious_link"),
        ("Перейди по ссылке http://185.20.11.4/login", "suspicious_link"),
        ("Félicitations tu as gagné 10000 Robux gratuits !", "unrealistic_reward"),
        ("Вы выиграли бесплатные скины и гемы!", "unrealistic_reward"),
        ("Ici le support technique de Telegram / administration de l'école", "authority_impersonation"),
        ("Пишет служба поддержки банка и администрация школы", "authority_impersonation"),
        ("Salut c'est moi ton ami, j'ai un gros problème bloqué sans téléphone", "friend_in_trouble"),
        ("Привет, это я, я в беде, выручи пожалуйста", "friend_in_trouble"),
        ("Envoie 500 roubles sur cette carte ou photo de ta carte bancaire", "payment_or_card_request"),
        ("Скинь деньги по СБП или сфоткай банковскую карту", "payment_or_card_request"),
        ("N'en parle surtout pas à tes parents ni à ton prof", "secrecy_pressure"),
        ("Только никому не говори, ни родителям, ни учителям", "secrecy_pressure"),
        ("Si tu refuses on va publier tes photos et bloquer ton compte", "emotional_manipulation"),
        ("Если не сделаешь, мы всем расскажем и заблокируем", "emotional_manipulation"),
        ("Donne ton adresse, numéro de téléphone et photo de carte scolaire", "personal_data_harvesting"),
        ("Пришли домашний адрес и фото паспорта или школьной карты", "personal_data_harvesting"),
        ("Écris-moi plutôt sur cette autre appli privée hors du chat", "channel_switch"),
        ("Переходи в другой мессенджер и установи приложение", "channel_switch"),
        ("Gagne 50 euros par jour facilement en likant des vidéos", "too_good_job_or_task"),
        ("Лёгкий заработок 3000 рублей в день за лайки без опыта", "too_good_job_or_task"),
    ],
)
def test_rule_detector_covers_all_12_signs_fr_and_ru(text: str, expected_sign: str):
    scores = RuleDetector().score(text)
    assert scores.get(expected_sign, 0.0) >= 0.55


def test_rule_detector_handles_edge_inputs_without_crashing():
    detector = RuleDetector()
    for edge in ("", "   ", "😀🔥🎉", "a" * 5000, "Срoчнo пeрeйди http://xn--p1ai/x"):
        res = detector.score(edge)
        assert isinstance(res, dict)


def test_pii_scrubber_masks_sensitive_tokens():
    scrubber = PIIScrubber()
    raw = "Appelle +7 999 111-22-33 ou @ivan_dev, mail a@b.ru, carte 4276 3800 1111 2222, https://ex.ru/?token=abc123"
    scrubbed = scrubber.scrub(raw)
    assert "999" not in scrubbed
    assert "@ivan_dev" not in scrubbed
    assert "a@b.ru" not in scrubbed
    assert "4276" not in scrubbed
    assert "abc123" not in scrubbed


@pytest.mark.parametrize(
    "unsafe",
    [
        "Attention, c'est une arnaque !",
        "Внимание, это мошенничество!",
        "Envoie-moi ton code SMS pour vérifier.",
        "Пришли код из СМС и оплати.",
        "Contacte la police et bloque ta carte bancaire.",
        "Обратись в МВД и заблокируй карту.",
    ],
)
def test_guardrail_blocks_forbidden_phrases(unsafe: str):
    flt = GuardrailFilter()
    fallback = "J'ai repéré des signes qui méritent ton attention."
    assert flt.is_safe(unsafe) is False
    assert flt.validate_and_sanitize(unsafe, fallback, "fr") == fallback
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_rules_and_guardrails.py -v`
Expected: `ModuleNotFoundError`

- [ ] **Step 3: Implement `rules.py`, `pii.py`, and `guardrails.py`**

Create `src/scam_guard/core/detection/rules.py`:
- Normalize text (`unicodedata.normalize("NFKC", text).lower()`) plus basic Cyrillic/Latin homoglyph folding for pattern checks (`а->a`, `е->e`, `о->o`, `р->p`, `с->c`, `х->x` when scanning URLs/domains).
- Dedicated regex/keyword rules for every single one of the 12 sign IDs in both FR and RU, plus URL inspection (`bit.ly`, `t.co`, `tinyurl`, `clck.ru`, `vk.cc`, `t.me/+`, raw IPv4 URLs, `xn--` punycode). Each matched pattern contributes weighted confidence capped at `1.0`.

Create `src/scam_guard/core/detection/pii.py`:
- `PIIScrubber.scrub(text)` replaces:
  - email addresses -> `[EMAIL]`
  - card-like 13–19 digit sequences (with spaces/hyphens) -> `[CARD]`
  - phone numbers -> `[PHONE]`
  - `@username` mentions -> `[USER]`
  - URL query string values (`?token=...&code=...`) -> `?[TOKEN]`

Create `src/scam_guard/core/detection/guardrails.py`:
- `GuardrailFilter` compiled regexes blocking:
  - absolute scam assertions (`c'est une arnaque`, `il s'agit d'une arnaque`, `arnaque confirmée`, `это мошенничество`, `это обман`, `точно мошенники`)
  - requests for codes/passwords/cards/payments (`envoie(-moi)? (le|ton) code`, `пришли(те)? код`, `оплати`, `donne.*mot de passe`, `paye`)
  - out-of-scope victim support / incident reporting (`police`, `gendarmerie`, `porte plainte`, `signale`, `bloque ta carte`, `contacte ta banque`, `мвд`, `роскомнадзор`, `полици`, `пожалуйся`, `заблокируй карту`, `обратись в банк`)
- `validate_and_sanitize(text, fallback, lang)` returns `text` if `is_safe(text)`, else returns `fallback` (asserting `fallback` itself passes `is_safe`).

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_rules_and_guardrails.py -v`
Expected: all parametrized cases pass.

- [ ] **Step 5: Commit**

```bash
git add src/scam_guard/core/detection/__init__.py src/scam_guard/core/detection/rules.py src/scam_guard/core/detection/pii.py src/scam_guard/core/detection/guardrails.py tests/test_rules_and_guardrails.py
git commit -m "feat: add FR/RU rule detector, PII scrubber, and output guardrails"
```

---

### Task 5: Local Classic ML Detector, Optional LLM Detector & Hybrid Pipeline

**Files:**
- Create: `src/scam_guard/core/detection/dataset.json`
- Create: `src/scam_guard/core/detection/train_ml.py`
- Create: `src/scam_guard/core/detection/ml_model.py`
- Create: `src/scam_guard/core/detection/llm.py`
- Create: `src/scam_guard/core/detection/pipeline.py`
- Test: `tests/test_detection.py`

**Interfaces:**
- Consumes: `KnowledgeBase` (`core/knowledge/loader.py`), `RuleDetector`, `PIIScrubber`, `GuardrailFilter`, `AnalyzeResult`, `DetectedSign`, `Language`
- Produces:
  - `train_and_save_model(dataset_path: Optional[Path] = None, output_path: Optional[Path] = None) -> Path`
  - `MLDetector(model_path: Optional[Path] = None)`: `is_loaded: bool`, `score(text: str) -> dict[str, float]`
  - `OptionalLLMDetector(enabled: bool, base_url: str, model: str, api_key: Optional[str], timeout_seconds: float, transport: Optional[httpx.AsyncBaseTransport] = None)`: `async def score(text: str) -> dict[str, float]`
  - `DetectionPipeline(kb: KnowledgeBase, rule_detector: RuleDetector, ml_detector: MLDetector, llm_detector: OptionalLLMDetector, guardrails: GuardrailFilter, threshold: float = 0.55)`: `async def analyze(text: str, lang: Language) -> AnalyzeResult`

- [ ] **Step 1: Write failing tests in `tests/test_detection.py`**

```python
import json
from pathlib import Path
import httpx
import pytest

from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.llm import OptionalLLMDetector
from scam_guard.core.detection.ml_model import MLDetector
from scam_guard.core.detection.pipeline import DetectionPipeline
from scam_guard.core.detection.rules import RuleDetector
from scam_guard.core.detection.train_ml import train_and_save_model
from scam_guard.core.knowledge.loader import load_knowledge_base


@pytest.fixture(scope="module")
def trained_model_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("ml") / "model.joblib"
    return train_and_save_model(output_path=out)


@pytest.mark.asyncio
async def test_benign_school_messages_stay_silent(trained_model_path: Path):
    kb = load_knowledge_base()
    pipeline = DetectionPipeline(
        kb=kb,
        rule_detector=RuleDetector(),
        ml_detector=MLDetector(trained_model_path),
        llm_detector=OptionalLLMDetector(enabled=False, base_url="", model="", api_key=None, timeout_seconds=5.0),
        guardrails=GuardrailFilter(),
        threshold=0.55,
    )
    benign_messages = [
        ("fr", "Salut, tu as fait l'exercice de maths page 42 pour demain ?"),
        ("fr", "On se retrouve devant le collège à 16h30 pour aller au foot."),
        ("ru", "Привет, ты сделал домашку по математике на завтра?"),
        ("ru", "Встречаемся после уроков в 15:00 возле библиотеки."),
        ("fr", "   "),
        ("ru", "👍📚"),
    ]
    for lang, msg in benign_messages:
        res = await pipeline.analyze(msg, lang)
        assert res.silence is True, f"False positive on benign message: {msg}"
        assert res.has_signs is False
        assert res.detected_signs == []


@pytest.mark.asyncio
async def test_scam_message_returns_up_to_4_safe_explained_signs(trained_model_path: Path):
    kb = load_knowledge_base()
    pipeline = DetectionPipeline(
        kb=kb,
        rule_detector=RuleDetector(),
        ml_detector=MLDetector(trained_model_path),
        llm_detector=OptionalLLMDetector(enabled=False, base_url="", model="", api_key=None, timeout_seconds=5.0),
        guardrails=GuardrailFilter(),
        threshold=0.55,
    )
    msg = "URGENT ! Support du jeu : tu as gagné 5000 gemmes gratuites, clique http://bit.ly/free et envoie le code SMS !"
    res = await pipeline.analyze(msg, "fr")
    assert res.silence is False
    assert res.has_signs is True
    assert 1 <= len(res.detected_signs) <= 4
    assert res.neutral_summary is not None
    assert GuardrailFilter().is_safe(res.neutral_summary)


@pytest.mark.asyncio
async def test_llm_scrubs_pii_and_falls_back_silently_on_timeout():
    captured_payloads = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_payloads.append(json.loads(request.content.decode("utf-8")))
        raise httpx.ReadTimeout("timed out")

    llm = OptionalLLMDetector(
        enabled=True,
        base_url="http://mock-llm/v1",
        model="qwen2.5:3b",
        api_key=None,
        timeout_seconds=1.0,
        transport=httpx.MockTransport(handler),
    )
    scores = await llm.score("Appelle +79991234567 ou test@mail.ru vite!")
    assert scores == {}
    sent_text = json.dumps(captured_payloads[0])
    assert "9991234567" not in sent_text
    assert "test@mail.ru" not in sent_text
    assert "[PHONE]" in sent_text and "[EMAIL]" in sent_text
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_detection.py -v`
Expected: `ModuleNotFoundError`

- [ ] **Step 3: Create `dataset.json`, `train_ml.py`, `ml_model.py`, `llm.py`, and `pipeline.py`**

- `dataset.json`: JSON array of `{"text": ..., "labels": [...]}` items (~8–10 bilingual FR+RU examples per sign covering all 12 signs, plus ~30 benign FR+RU school/gaming/friendship messages with `"labels": []` so `LogisticRegression` calibrates cleanly with minimal false positives).
- `train_ml.py`: builds a `Pipeline` with `FeatureUnion([("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=1)), ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=1))])`, `MultiLabelBinarizer(classes=ALL_SIGN_IDS)`, and `OneVsRestClassifier(LogisticRegression(max_iter=1000, class_weight="balanced"))`, and saves `{"pipeline": ..., "classes": ALL_SIGN_IDS}` with `joblib.dump`.
- `ml_model.py`: loads `.joblib` if present (if missing at runtime, falls back cleanly or exposes `is_loaded = False` and returns `{}`). `score(text)` returns `{sign_id: float(prob)}` via `predict_proba`.
- `llm.py`: when `enabled=False`, immediately returns `{}`. When `enabled=True`, scrubs text via `PIIScrubber`, posts a JSON-prompted chat completion to `{base_url}/chat/completions` with `timeout=timeout_seconds`, parses `{"scores": {sign_id: float}}`, and catches all `httpx.HTTPError`, `TimeoutError`, and `json.JSONDecodeError` silently (logging a sanitized warning without user text).
- `pipeline.py`: handles empty/whitespace inputs by immediately returning `AnalyzeResult(has_signs=False, detected_signs=[], silence=True)`; otherwise runs `RuleDetector`, `MLDetector`, and `OptionalLLMDetector`, applies the exact Spec Section 4.1 combination formula (`max(rule, 0.85 * ml, 0.90 * llm_if_enabled)` + `+0.10` confirmation bonus when `>= 2` stages `>= 0.35`, capped at `1.0`), filters `>= threshold`, sorts descending, keeps top 4, resolves localized `DetectedSign` objects from `kb`, formats `neutral_summary` via `kb.t(...)`, and enforces `guardrails.validate_and_sanitize(...)`.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_detection.py -v`
Expected: `3 passed` (all benign tests silent, multi-sign scam detected, LLM PII scrubbing + timeout fallback verified).

- [ ] **Step 5: Commit**

```bash
git add src/scam_guard/core/detection/dataset.json src/scam_guard/core/detection/train_ml.py src/scam_guard/core/detection/ml_model.py src/scam_guard/core/detection/llm.py src/scam_guard/core/detection/pipeline.py tests/test_detection.py
git commit -m "feat: add local ML detector, optional PII-scrubbed LLM stage, and hybrid pipeline"
```

---

### Task 6: Interactive Simulator Engine & Core Application Service

**Files:**
- Create: `src/scam_guard/core/simulator/__init__.py`
- Create: `src/scam_guard/core/simulator/engine.py`
- Create: `src/scam_guard/core/service.py`
- Test: `tests/test_simulator_and_service.py`

**Interfaces:**
- Consumes: `KnowledgeBase`, `DetectionPipeline`, `PrivacyCrypto`, `SQLiteRepository`, `UserPreferences`, `AnalyzeResult`, `ScenarioOverview`, `SimulationProgress`, `ScamSign`
- Produces:
  - `SimulatorError(ValueError)`
  - `SimulatorEngine(kb: KnowledgeBase, repo: SQLiteRepository)`:
    - `list_scenarios(lang: Language) -> list[ScenarioOverview]`
    - `async def start_session(scenario_id: str, lang: Language, user_hash: Optional[str] = None) -> SimulationProgress`
    - `async def submit_answer(session_id: str, choice_id: str) -> SimulationProgress`
  - `ScamGuardService(kb, pipeline, simulator, repo, crypto, group_cooldown_seconds=60)`:
    - `hash_user(platform: Platform, raw_user_id: str) -> str`
    - `async def get_or_create_user(platform: Platform, raw_user_id: str, default_lang: Language = "ru") -> UserPreferences`
    - `async def set_language(user_hash: str, lang: Language) -> UserPreferences`
    - `async def grant_consent(user_hash: str) -> UserPreferences`
    - `async def toggle_pause(user_hash: str) -> UserPreferences`
    - `async def toggle_reminders(user_hash: str, raw_chat_id: str) -> UserPreferences`
    - `async def delete_my_data(user_hash: str) -> None`
    - `async def list_signs(lang: Language) -> list[ScamSign]`
    - `async def list_scenarios(lang: Language) -> list[ScenarioOverview]`
    - `async def start_simulation(scenario_id: str, lang: Language, user_hash: Optional[str] = None) -> SimulationProgress`
    - `async def answer_simulation(session_id: str, choice_id: str) -> SimulationProgress`
    - `async def analyze_passive_message(platform: Platform, raw_user_id: str, raw_chat_id: str, is_group: bool, text: str) -> AnalyzeResult`
    - `async def analyze_on_demand(text: str, lang: Language) -> AnalyzeResult`
    - `async def list_due_reminders(older_than_iso: str) -> list[tuple[str, Language, str]]` (returns decrypted `raw_chat_id`)
    - `async def mark_reminder_sent(user_hash: str, sent_at_iso: str) -> None`

- [ ] **Step 1: Write failing tests in `tests/test_simulator_and_service.py`**

```python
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
async def test_simulator_scores_and_tracks_missed_signs_and_rejects_bad_states(tmp_path: Path):
    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / "sim.db")
    await repo.init()
    engine = SimulatorEngine(kb, repo)

    progress = await engine.start_session("free_game_gift", "fr")
    assert progress.completed is False
    assert progress.current_step is not None

    scenario = kb.get_scenario("free_game_gift")
    for idx, step in enumerate(scenario.steps):
        # Pick safe on step 0, risky on step 1, safe on step 2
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
async def test_service_consent_cooldown_and_zero_text_stored_or_logged(tmp_path: Path, caplog):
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
    service = ScamGuardService(kb, pipeline, SimulatorEngine(kb, repo), repo, crypto, group_cooldown_seconds=60)

    # Unconsented user -> silence even on scam text
    marker_text = "MARKER_UNIQUE_TEXT_999 Urgent envoie le code SMS vite!"
    r1 = await service.analyze_passive_message("telegram", "u1", "grp1", True, marker_text)
    assert r1.silence is True

    prefs = await service.get_or_create_user("telegram", "u1", "fr")
    await service.grant_consent(prefs.user_hash)

    logger = logging.getLogger("scam_guard")
    logger.addFilter(PrivacyLogFilter())
    with caplog.at_level(logging.INFO, logger="scam_guard"):
        r2 = await service.analyze_passive_message("telegram", "u1", "grp1", True, marker_text)
        assert r2.silence is False
        # Group cooldown suppresses immediate second alert
        r3 = await service.analyze_passive_message("telegram", "u1", "grp1", True, marker_text)
        assert r3.silence is True

    assert "MARKER_UNIQUE_TEXT_999" not in caplog.text
    with sqlite3.connect(db_path) as conn:
        dump = "\n".join(conn.iterdump())
    assert "MARKER_UNIQUE_TEXT_999" not in dump
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_simulator_and_service.py -v`
Expected: `ModuleNotFoundError`

- [ ] **Step 3: Implement `engine.py` and `service.py`**

Create `src/scam_guard/core/simulator/engine.py` (`session_id = uuid4().hex[:16]` so callback payloads stay well under Telegram's 64-byte limit) and `src/scam_guard/core/service.py` implementing all methods in `Interfaces`, including the in-memory `dict[str, float]` TTL group cooldown tracker keyed by `crypto.hash_user_id(platform, raw_chat_id)` (never raw `chat_id`).

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_simulator_and_service.py -v`
Expected: `2 passed`

- [ ] **Step 5: Commit**

```bash
git add src/scam_guard/core/simulator/ src/scam_guard/core/service.py tests/test_simulator_and_service.py
git commit -m "feat: add simulator engine and ScamGuardService application facade"
```

---

### Task 7: Messenger Adapter Contract, Shared Dialog Router, Telegram Adapter & Scheduler

**Files:**
- Create: `src/scam_guard/adapters/base.py`
- Create: `src/scam_guard/adapters/router.py`
- Create: `src/scam_guard/adapters/telegram/__init__.py`
- Create: `src/scam_guard/adapters/telegram/adapter.py`
- Create: `src/scam_guard/adapters/scheduler.py`
- Test: `tests/test_telegram_adapter.py`

**Interfaces:**
- Consumes: `ScamGuardService`, `KnowledgeBase`, `Language`, `Platform`
- Produces:
  - `InlineButton`, `IncomingEvent`, `OutgoingReply`, `MessengerAdapter` (`adapters/base.py`)
  - `EventRouter(service: ScamGuardService, kb: KnowledgeBase, webapp_url: Optional[str] = None)`: `async def handle_event(event: IncomingEvent) -> Optional[OutgoingReply]`
  - `TelegramAdapter(token: str, router: EventRouter, service: ScamGuardService, kb: KnowledgeBase)` implementing `MessengerAdapter`
  - `ReminderScheduler(service: ScamGuardService, adapters: dict[Platform, MessengerAdapter], interval_seconds: int = 3600)`: `async def run_once() -> int`, `start()`, `stop()`

- [ ] **Step 1: Write failing tests in `tests/test_telegram_adapter.py`**

```python
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock
import pytest

from scam_guard.adapters.base import IncomingEvent
from scam_guard.adapters.router import EventRouter
from scam_guard.adapters.scheduler import ReminderScheduler
from scam_guard.adapters.storage.sqlite_repo import SQLiteRepository
from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.llm import OptionalLLMDetector
from scam_guard.core.detection.ml_model import MLDetector
from scam_guard.core.detection.pipeline import DetectionPipeline
from scam_guard.core.detection.rules import RuleDetector
from scam_guard.core.knowledge.loader import load_knowledge_base
from scam_guard.core.privacy.crypto import PrivacyCrypto
from scam_guard.core.service import ScamGuardService
from scam_guard.core.simulator.engine import SimulatorEngine


@pytest.mark.asyncio
async def test_router_onboarding_passive_check_simulator_and_privacy(tmp_path: Path):
    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / "tg.db")
    await repo.init()
    crypto = PrivacyCrypto("tg-salt")
    pipeline = DetectionPipeline(
        kb=kb,
        rule_detector=RuleDetector(),
        ml_detector=MLDetector(None),
        llm_detector=OptionalLLMDetector(False, "", "", None, 5.0),
        guardrails=GuardrailFilter(),
    )
    service = ScamGuardService(kb, pipeline, SimulatorEngine(kb, repo), repo, crypto)
    router = EventRouter(service=service, kb=kb, webapp_url="https://example.test/app")

    start_reply = await router.handle_event(
        IncomingEvent(platform="telegram", raw_user_id="100", raw_chat_id="100", is_group=False, command="start", deep_link_arg="fr")
    )
    assert start_reply is not None
    assert any(b.callback_data == "consent:accept" for row in start_reply.buttons for b in row)

    consent_reply = await router.handle_event(
        IncomingEvent(platform="telegram", raw_user_id="100", raw_chat_id="100", is_group=False, callback_data="consent:accept")
    )
    assert consent_reply is not None

    # Benign text stays completely silent
    benign_reply = await router.handle_event(
        IncomingEvent(platform="telegram", raw_user_id="100", raw_chat_id="100", is_group=False, text="On se voit demain à la cantine.")
    )
    assert benign_reply is None

    # Scam text triggers compact alert with details + practice buttons
    scam_reply = await router.handle_event(
        IncomingEvent(platform="telegram", raw_user_id="100", raw_chat_id="100", is_group=False, text="URGENT envoie le code SMS vite!")
    )
    assert scam_reply is not None
    callbacks = [b.callback_data for row in scam_reply.buttons for b in row if b.callback_data]
    assert any(c.startswith("details:") for c in callbacks)
    assert any(c.startswith("sim_start:") for c in callbacks)

    # Pause -> subsequent scam text stays silent
    await router.handle_event(
        IncomingEvent(platform="telegram", raw_user_id="100", raw_chat_id="100", is_group=False, callback_data="settings:pause")
    )
    paused_reply = await router.handle_event(
        IncomingEvent(platform="telegram", raw_user_id="100", raw_chat_id="100", is_group=False, text="URGENT envoie le code SMS vite!")
    )
    assert paused_reply is None

    # Reminder scheduler sends reminder when opted in
    await router.handle_event(
        IncomingEvent(platform="telegram", raw_user_id="100", raw_chat_id="100", is_group=False, callback_data="settings:reminders")
    )
    mock_adapter = AsyncMock()
    mock_adapter.send_reminder = AsyncMock(return_value=True)
    scheduler = ReminderScheduler(service=service, adapters={"telegram": mock_adapter})
    sent = await scheduler.run_once(now=datetime(2099, 1, 1, tzinfo=timezone.utc))
    assert sent == 1
    mock_adapter.send_reminder.assert_awaited_once_with("100", "fr")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_telegram_adapter.py -v`
Expected: `ModuleNotFoundError`

- [ ] **Step 3: Implement `base.py`, `router.py`, `telegram/adapter.py`, and `scheduler.py`**

- `adapters/base.py`: `InlineButton`, `IncomingEvent`, `OutgoingReply`, `MessengerAdapter` (`Protocol`). Note: `OutgoingReply` also supports `keyboard_buttons: list[list[str]]` for persistent reply menus and `edit_message: bool = False` for smooth inline updates.
- `adapters/router.py`: handles commands (`/start`, `/help`, menu labels in FR/RU), callbacks (`lang:fr|ru`, `consent:accept`, `details:<comma_sign_ids>`, `sim_list`, `sim_start:<scenario_id>`, `sim_ans:<session_id>:<choice_id>`, `signs_list:<page>`, `settings:menu|pause|reminders|lang|mydata|delete`), and passive/forwarded messages (`analyze_passive_message`), returning `None` whenever `result.silence` is True. Note: keep callback data under 64 bytes (Telegram limit) using short 8-char session ID prefixes or full UUIDs (`sim_ans:` + 12-char short ID or compact UUID hex — e.g., `uuid4().hex[:16]` gives 16 chars, `sim_ans:<16>:<choice_id>` < 35 bytes!).
- `adapters/telegram/adapter.py`: maps `aiogram.types.Message` and `CallbackQuery` into `IncomingEvent`, converts `OutgoingReply` into `InlineKeyboardMarkup` (including `WebAppInfo(url=...)` when `btn.web_app_url` is set and `platform == "telegram"`) or `ReplyKeyboardMarkup`, and runs polling cleanly with `start()`/`stop()`.
- `adapters/scheduler.py`: queries `service.list_due_reminders(seven_days_ago_iso)`, dispatches via `adapter.send_reminder(raw_chat_id, lang)`, and calls `service.mark_reminder_sent(...)`.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_telegram_adapter.py -v`
Expected: all tests pass.

- [ ] **Step 5: Commit**

```bash
git add src/scam_guard/adapters/base.py src/scam_guard/adapters/router.py src/scam_guard/adapters/telegram/ src/scam_guard/adapters/scheduler.py tests/test_telegram_adapter.py
git commit -m "feat: add MessengerAdapter contract, shared EventRouter, Telegram adapter, and scheduler"
```

---

### Task 8: MAX Messenger Adapter (Ready to Plug In)

**Files:**
- Create: `src/scam_guard/adapters/max/__init__.py`
- Create: `src/scam_guard/adapters/max/client.py`
- Create: `src/scam_guard/adapters/max/adapter.py`
- Test: `tests/test_max_adapter.py`

**Interfaces:**
- Consumes: `MessengerAdapter`, `IncomingEvent`, `OutgoingReply`, `EventRouter`
- Produces:
  - `MaxBotClient(token: str, base_url: str, transport: Optional[httpx.AsyncBaseTransport] = None)`: `get_updates(marker)`, `send_message(chat_id, text, buttons)`
  - `MaxAdapter(token: str, base_url: str, router: EventRouter, transport: Optional[httpx.AsyncBaseTransport] = None)` implementing `MessengerAdapter`

- [ ] **Step 1: Write failing tests in `tests/test_max_adapter.py`**

```python
import json
from pathlib import Path
import httpx
import pytest

from scam_guard.adapters.max.adapter import MaxAdapter
from scam_guard.adapters.router import EventRouter
from scam_guard.adapters.storage.sqlite_repo import SQLiteRepository
from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.llm import OptionalLLMDetector
from scam_guard.core.detection.ml_model import MLDetector
from scam_guard.core.detection.pipeline import DetectionPipeline
from scam_guard.core.detection.rules import RuleDetector
from scam_guard.core.knowledge.loader import load_knowledge_base
from scam_guard.core.privacy.crypto import PrivacyCrypto
from scam_guard.core.service import ScamGuardService
from scam_guard.core.simulator.engine import SimulatorEngine


@pytest.mark.asyncio
async def test_max_adapter_routes_updates_and_stays_silent_on_benign(tmp_path: Path):
    posted = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path.endswith("/messages"):
            posted.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={"message": {"body": {"mid": "m1"}}})
        return httpx.Response(200, json={"updates": []})

    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / "max.db")
    await repo.init()
    crypto = PrivacyCrypto("max-salt")
    pipeline = DetectionPipeline(kb, RuleDetector(), MLDetector(None), OptionalLLMDetector(False, "", "", None, 5.0), GuardrailFilter())
    service = ScamGuardService(kb, pipeline, SimulatorEngine(kb, repo), repo, crypto)
    router = EventRouter(service=service, kb=kb)
    adapter = MaxAdapter(token="max-test-token", base_url="https://platform-api.max.ru", router=router, transport=httpx.MockTransport(handler))

    await adapter.process_update({"update_type": "message_created", "message": {"sender": {"user_id": 77}, "recipient": {"chat_id": 88}, "body": {"text": "/start ru"}}})
    await adapter.process_update({"update_type": "message_callback", "callback": {"user": {"user_id": 77}, "payload": "consent:accept"}, "message": {"recipient": {"chat_id": 88}}})
    count_before_benign = len(posted)

    await adapter.process_update({"update_type": "message_created", "message": {"sender": {"user_id": 77}, "recipient": {"chat_id": 88}, "body": {"text": "Привет, увидимся на уроке!"}}})
    assert len(posted) == count_before_benign

    assert await adapter.send_reminder("88", "ru") is True
    assert len(posted) == count_before_benign + 1
    await adapter.stop()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_max_adapter.py -v`
Expected: `ModuleNotFoundError`

- [ ] **Step 3: Implement `client.py` and `adapter.py`**

Implement `MaxBotClient` using `Authorization: <token>` header against MAX Bot API endpoints (`/updates`, `/messages`) and `MaxAdapter` implementing `start()`, `stop()`, `send_reply()`, `send_reminder()`, and `process_update()`.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_max_adapter.py -v`
Expected: `3 passed`

- [ ] **Step 5: Commit**

```bash
git add src/scam_guard/adapters/max/ tests/test_max_adapter.py
git commit -m "feat: add MAX messenger adapter implementing MessengerAdapter contract"
```

---

### Task 9: FastAPI REST API (`/api/v1/`), Telegram `initData` Auth & Telegram Mini App (`webapp/`)

**Files:**
- Create: `src/scam_guard/adapters/http/__init__.py`
- Create: `src/scam_guard/adapters/http/auth.py`
- Create: `src/scam_guard/adapters/http/routes.py`
- Create: `src/scam_guard/adapters/http/app.py`
- Create: `src/scam_guard/webapp/index.html`
- Create: `src/scam_guard/webapp/styles.css`
- Create: `src/scam_guard/webapp/app.js`
- Test: `tests/test_api.py`

**Interfaces:**
- Consumes: `ScamGuardService`, `Settings`, `AnalyzeRequest`, `AnalyzeResult`, `ScamSign`, `ScenarioOverview`, `SimulationProgress`
- Produces:
  - `verify_telegram_init_data(init_data: str, bot_token: str, max_age_seconds: int = 86400) -> dict[str, str]` (`auth.py`)
  - `create_app(service: ScamGuardService, settings: Settings, ml_loaded: bool = False, active_adapters: Optional[list[str]] = None) -> FastAPI` (`app.py`)
  - Routes:
    - `GET /api/v1/health`
    - `GET /api/v1/signs?lang=fr|ru`
    - `GET /api/v1/scenarios?lang=fr|ru`
    - `POST /api/v1/simulator/start`
    - `POST /api/v1/simulator/answer`
    - `POST /api/v1/analyze`
    - `GET /` (serves `webapp/index.html`)

- [ ] **Step 1: Write failing tests in `tests/test_api.py`**

```python
import hashlib
import hmac
import time
from urllib.parse import urlencode
from pathlib import Path
from fastapi.testclient import TestClient
import pytest

from scam_guard.adapters.http.app import create_app
from scam_guard.adapters.storage.sqlite_repo import SQLiteRepository
from scam_guard.config import Settings
from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.llm import OptionalLLMDetector
from scam_guard.core.detection.ml_model import MLDetector
from scam_guard.core.detection.pipeline import DetectionPipeline
from scam_guard.core.detection.rules import RuleDetector
from scam_guard.core.knowledge.loader import load_knowledge_base
from scam_guard.core.privacy.crypto import PrivacyCrypto
from scam_guard.core.service import ScamGuardService
from scam_guard.core.simulator.engine import SimulatorEngine


def _build_init_data(bot_token: str, user_json: str = '{"id":123}') -> str:
    params = {"auth_date": str(int(time.time())), "query_id": "AAH", "user": user_json}
    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(params.items()))
    secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
    params["hash"] = hmac.new(secret_key, data_check_string.encode("utf-8"), hashlib.sha256).hexdigest()
    return urlencode(params)


@pytest.mark.asyncio
async def test_api_endpoints_and_init_data_auth(tmp_path: Path):
    kb = load_knowledge_base()
    repo = SQLiteRepository(tmp_path / "api.db")
    await repo.init()
    pipeline = DetectionPipeline(kb, RuleDetector(), MLDetector(None), OptionalLLMDetector(False, "", "", None, 5.0), GuardrailFilter())
    service = ScamGuardService(kb, pipeline, SimulatorEngine(kb, repo), repo, PrivacyCrypto("api-salt"))
    settings = Settings(privacy_secret_salt="api-salt", telegram_bot_token="123456:TESTTOKEN", allow_anonymous_webapp=False, _env_file=None)
    app = create_app(service=service, settings=settings, ml_loaded=False, active_adapters=["telegram"])

    with TestClient(app) as client:
        assert client.get("/api/v1/health").json()["status"] == "ok"
        assert len(client.get("/api/v1/signs?lang=fr").json()) == 12
        assert len(client.get("/api/v1/scenarios?lang=ru").json()) == 6
        assert "telegram-web-app.js" in client.get("/").text

        # Missing or tampered initData -> 401
        assert client.post("/api/v1/analyze", json={"text": "test", "lang": "fr"}).status_code == 401
        assert client.post("/api/v1/analyze", json={"text": "test", "lang": "fr"}, headers={"X-Telegram-Init-Data": "hash=bad&auth_date=1"}).status_code == 401

        valid_header = {"X-Telegram-Init-Data": _build_init_data("123456:TESTTOKEN")}
        benign = client.post("/api/v1/analyze", json={"text": "Salut tu viens au foot ?", "lang": "fr"}, headers=valid_header)
        assert benign.status_code == 200 and benign.json()["silence"] is True

        scam = client.post("/api/v1/analyze", json={"text": "URGENT envoie le code SMS vite!", "lang": "fr"}, headers=valid_header)
        assert scam.status_code == 200 and scam.json()["silence"] is False

        start = client.post("/api/v1/simulator/start", json={"scenario_id": "free_game_gift", "lang": "fr"}).json()
        bad_ans = client.post("/api/v1/simulator/answer", json={"session_id": "unknown", "choice_id": "c1"})
        assert bad_ans.status_code == 404
        assert start["current_step"]["total_steps"] == 3
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_api.py -v`
Expected: `ModuleNotFoundError`

- [ ] **Step 3: Implement `auth.py`, `routes.py`, `app.py`, and `webapp/` (`index.html`, `styles.css`, `app.js`)**

- `auth.py`: follows Telegram's exact WebApp validation (`secret_key = HMAC-SHA256("WebAppData", bot_token)`, `data_check_string` sorted `k=v` joined by `\n` excluding `hash`, constant-time `hmac.compare_digest`, `auth_date` freshness check).
- `webapp/index.html`, `styles.css`, `app.js`: clean vanilla responsive UI using `var(--tg-theme-bg-color, #f6f8fb)` etc., FR/RU toggle button, 3 tabs (**Simulateur (6 défis)**, **Vérifier un texte**, **Les 12 signes**), passing `window.Telegram?.WebApp?.initData || ""` in `X-Telegram-Init-Data`. Zero victim-support or reporting UI.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_api.py -v`
Expected: all API and Mini App tests pass.

- [ ] **Step 5: Commit**

```bash
git add src/scam_guard/adapters/http/ src/scam_guard/webapp/ tests/test_api.py
git commit -m "feat: add FastAPI /api/v1 endpoints, Telegram initData auth, and Mini App"
```

---

### Task 10: Unified Entrypoint (`main.py`), Multi-Stage Docker Deployment & README

**Files:**
- Create: `src/scam_guard/main.py`
- Create: `Dockerfile`
- Create: `docker-compose.yml`
- Create: `README.md`
- Test: `tests/test_main.py`

**Interfaces:**
- Consumes: `Settings`, `load_knowledge_base`, `PrivacyCrypto`, `PrivacyLogFilter`, `SQLiteRepository`, `DetectionPipeline`, `SimulatorEngine`, `ScamGuardService`, `EventRouter`, `TelegramAdapter`, `MaxAdapter`, `ReminderScheduler`, `create_app`
- Produces:
  - `create_configured_app(settings: Settings) -> FastAPI` (`main.py`)
  - `run() -> None` (`main.py`)

- [ ] **Step 1: Write failing test in `tests/test_main.py`**

```python
import pytest
from fastapi.testclient import TestClient

from scam_guard.config import Settings
from scam_guard.main import create_configured_app


def test_configured_app_starts_without_bot_tokens(tmp_path):
    settings = Settings(
        privacy_secret_salt="test-salt-main",
        database_path=tmp_path / "main.db",
        telegram_bot_token=None,
        max_bot_token=None,
        _env_file=None,
    )
    app = create_configured_app(settings)
    with TestClient(app) as client:
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["active_adapters"] == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_main.py -v`
Expected: `ModuleNotFoundError: No module named 'scam_guard.main'`

- [ ] **Step 3: Implement `main.py`, `Dockerfile`, `docker-compose.yml`, and `README.md`**

- `main.py`: configures logging with `PrivacyLogFilter`, calls `settings.validate_runtime()`, loads `KnowledgeBase`, builds `DetectionPipeline` (and trains ML model if missing at configured `ml_model_path`), attaches FastAPI lifespan that initializes `SQLiteRepository`, conditionally starts `TelegramAdapter` (if `telegram_bot_token`) and `MaxAdapter` (if `max_bot_token`) plus `ReminderScheduler`, and stops them cleanly on shutdown.
- `Dockerfile`:
  - Stage 1 (`builder`, `python:3.12-slim`): installs project + deps into `/opt/venv`, runs `python -m scam_guard.core.detection.train_ml --output /app/src/scam_guard/core/detection/model.joblib`.
  - Stage 2 (`runtime`, `python:3.12-slim`): copies `/opt/venv` and `/app`, creates non-root user `scamguard`, creates `/app/data` owned by `scamguard`, switches to `USER scamguard`, exposes `8000`, sets `HEALTHCHECK` calling `python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health')"` and `CMD ["python", "-m", "scam_guard.main"]`.
- `docker-compose.yml`: defines `scam-guard` (`build: .`, `ports: ["8000:8000"]`, `env_file: .env`, `volumes: ["./data:/app/data"]`) and optional `ollama` service under `profiles: ["llm"]`.
- `README.md`: documents setup, `.env`, local `pytest`, Docker build/run, `--profile llm` Ollama usage, HTTPS requirement for Telegram Mini App (Caddy / reverse proxy / tunnel), and local browser preview (`ALLOW_ANONYMOUS_WEBAPP=true`).

- [ ] **Step 4: Run full test suite and Docker validation**

Run: `pytest -v`
Expected: all tests across `tests/` pass offline (`0 failed`).

Run (if Docker daemon is running): `docker compose config -q` and `docker build -t scam-guard:local .`
Expected: valid compose file and successful multi-stage image build.

- [ ] **Step 5: Commit**

```bash
git add src/scam_guard/main.py Dockerfile docker-compose.yml README.md tests/test_main.py
git commit -m "feat: add unified entrypoint, Docker deployment, and documentation"
```
