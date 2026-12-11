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


def test_settings_fails_fast_when_salt_whitespace_or_prod_placeholder():
    whitespace_settings = Settings(privacy_secret_salt="   ", _env_file=None)
    with pytest.raises(ValueError, match="PRIVACY_SECRET_SALT"):
        whitespace_settings.validate_runtime()

    prod_settings = Settings(
        app_env="production",
        privacy_secret_salt="change-me-use-a-long-random-secret-salt",
        _env_file=None,
    )
    with pytest.raises(ValueError, match="PRIVACY_SECRET_SALT"):
        prod_settings.validate_runtime()

    prod_whitespace_case = Settings(
        app_env=" Production ",
        privacy_secret_salt="change-me-use-a-long-random-secret-salt",
        _env_file=None,
    )
    with pytest.raises(ValueError, match="PRIVACY_SECRET_SALT"):
        prod_whitespace_case.validate_runtime()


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
