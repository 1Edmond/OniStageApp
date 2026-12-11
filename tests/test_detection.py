import json
from pathlib import Path

import httpx
import pytest

from scam_guard.core.detection import (
    DetectionPipeline,
    MLDetector,
    OptionalLLMDetector,
)
from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.rules import RuleDetector
from scam_guard.core.detection.train_ml import train_and_save_model
from scam_guard.core.knowledge.loader import KnowledgeBase, load_knowledge_base
from scam_guard.core.schemas import ScamSign


@pytest.fixture(scope="module")
def trained_model_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("ml") / "model.joblib"
    return train_and_save_model(output_path=out)


@pytest.mark.asyncio
async def test_benign_school_messages_stay_silent(trained_model_path: Path) -> None:
    kb = load_knowledge_base()
    pipeline = DetectionPipeline(
        kb=kb,
        rule_detector=RuleDetector(),
        ml_detector=MLDetector(trained_model_path),
        llm_detector=OptionalLLMDetector(
            enabled=False, base_url="", model="", api_key=None, timeout_seconds=5.0
        ),
        guardrails=GuardrailFilter(),
        threshold=0.55,
    )
    benign_messages = [
        ("fr", "Salut, tu as fait l'exercice de maths page 42 pour demain ?"),
        ("fr", "On se retrouve devant le collège à 16h30 pour aller au foot."),
        ("fr", "On se retrouve dans 10 minutes devant le collège."),
        ("fr", "Tu viens au foot après les cours ?"),
        ("ru", "Привет, ты сделал домашку по математике на завтра?"),
        ("ru", "Встречаемся после уроков в 15:00 возле библиотеки."),
        ("ru", "Если не сделаешь домашку к пятнице, сдашь позже."),
        ("ru", "Перейди по ссылке https://school.ru/homework"),
        ("ru", "Нас перевели в другой чат по математике"),
        ("fr", ""),
        ("fr", "   "),
        ("ru", "👍📚"),
        ("fr", "a " * 2500),
    ]
    for lang, msg in benign_messages:
        res = await pipeline.analyze(msg, lang)
        assert res.silence is True, f"False positive on benign message: {msg[:60]}"
        assert res.has_signs is False
        assert res.detected_signs == []


@pytest.mark.asyncio
async def test_scam_message_returns_up_to_4_safe_explained_signs(
    trained_model_path: Path,
) -> None:
    kb = load_knowledge_base()
    pipeline = DetectionPipeline(
        kb=kb,
        rule_detector=RuleDetector(),
        ml_detector=MLDetector(trained_model_path),
        llm_detector=OptionalLLMDetector(
            enabled=False, base_url="", model="", api_key=None, timeout_seconds=5.0
        ),
        guardrails=GuardrailFilter(),
        threshold=0.55,
    )
    msg = (
        "URGENT ! Support du jeu : tu as gagné 5000 gemmes gratuites, "
        "clique http://bit.ly/free et envoie le code SMS !"
    )
    res = await pipeline.analyze(msg, "fr")
    assert res.silence is False
    assert res.has_signs is True
    assert 1 <= len(res.detected_signs) <= 4
    confidences = [s.confidence for s in res.detected_signs]
    assert confidences == sorted(confidences, reverse=True)
    assert res.neutral_summary is not None
    assert GuardrailFilter().is_safe(res.neutral_summary)


@pytest.mark.asyncio
async def test_llm_scrubs_pii_and_falls_back_silently_on_timeout() -> None:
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


@pytest.mark.asyncio
async def test_llm_malformed_json_and_http_500_fall_back_silently() -> None:
    def bad_json_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": "not-json"}}]})

    llm1 = OptionalLLMDetector(
        True, "http://mock-llm/v1", "m", None, 1.0, transport=httpx.MockTransport(bad_json_handler)
    )
    assert await llm1.score("Urgent") == {}

    def error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="Server error")

    llm2 = OptionalLLMDetector(
        True, "http://mock-llm/v1", "m", None, 1.0, transport=httpx.MockTransport(error_handler)
    )
    assert await llm2.score("Urgent") == {}


@pytest.mark.asyncio
async def test_llm_disabled_makes_no_calls_and_returns_empty() -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    llm = OptionalLLMDetector(
        enabled=False,
        base_url="http://mock-llm/v1",
        model="qwen2.5:3b",
        api_key="secret",
        timeout_seconds=5.0,
        transport=httpx.MockTransport(handler),
    )
    assert await llm.score("Urgent!") == {}
    assert called is False


@pytest.mark.asyncio
async def test_llm_parses_valid_scores_filters_unknown_and_clamps() -> None:
    captured_headers: list[httpx.Headers] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_headers.append(request.headers)
        content = json.dumps(
            {
                "false_urgency": 1.4,
                "suspicious_link": -0.2,
                "code_or_password_request": 0.72,
                "unknown_sign": 0.99,
            }
        )
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    llm = OptionalLLMDetector(
        enabled=True,
        base_url="http://mock-llm/v1/",
        model="qwen2.5:3b",
        api_key="test-key",
        timeout_seconds=5.0,
        transport=httpx.MockTransport(handler),
    )
    scores = await llm.score("Urgent")
    assert captured_headers[0].get("authorization") == "Bearer test-key"
    assert "unknown_sign" not in scores
    assert scores["false_urgency"] == 1.0
    assert scores["suspicious_link"] == 0.0
    assert scores["code_or_password_request"] == pytest.approx(0.72)


def test_ml_detector_missing_model_and_edge_inputs(tmp_path: Path) -> None:
    det_none = MLDetector(None)
    assert det_none.is_loaded is False
    assert det_none.score("Urgent") == {}

    det_missing = MLDetector(tmp_path / "does_not_exist.joblib")
    assert det_missing.is_loaded is False
    assert det_missing.score("Urgent") == {}


def test_ml_detector_edge_inputs_when_loaded(trained_model_path: Path) -> None:
    det = MLDetector(trained_model_path)
    assert det.is_loaded is True
    assert det.score("") == {}
    assert det.score("   \n\t ") == {}
    long_scores = det.score("urgent " * 2000)
    assert isinstance(long_scores, dict)
    assert all(0.0 <= v <= 1.0 for v in long_scores.values())


@pytest.mark.asyncio
async def test_pipeline_combination_formula_and_guardrail_fallback() -> None:
    class StubRules(RuleDetector):
        def score(self, text: str) -> dict[str, float]:
            return {
                "false_urgency": 0.50,
                "suspicious_link": 0.60,
                "code_or_password_request": 0.70,
                "unrealistic_reward": 0.65,
                "authority_impersonation": 0.56,
            }

    class StubML(MLDetector):
        def __init__(self) -> None:
            self.is_loaded = True

        def score(self, text: str) -> dict[str, float]:
            return {
                "false_urgency": 0.40,  # confirm count=2 (0.50, 0.40 >= 0.35) -> max(0.5, 0.34)+0.1 = 0.60
                "suspicious_link": 0.10,  # confirm count=1 -> 0.60
            }

    class StubLLM(OptionalLLMDetector):
        def __init__(self) -> None:
            super().__init__(enabled=True, base_url="http://mock", model="m", api_key=None, timeout_seconds=5.0)

        async def score(self, text: str) -> dict[str, float]:
            return {
                "authority_impersonation": 0.80,  # max(0.56, 0, 0.72) + 0.10 = 0.82
            }

    kb = load_knowledge_base()
    pipeline = DetectionPipeline(
        kb=kb,
        rule_detector=StubRules(),
        ml_detector=StubML(),
        llm_detector=StubLLM(),
        guardrails=GuardrailFilter(),
        threshold=0.55,
    )
    res = await pipeline.analyze("test message", "fr")
    assert res.silence is False
    assert len(res.detected_signs) == 4
    by_id = {s.sign_id: s for s in res.detected_signs}
    assert by_id["authority_impersonation"].confidence == pytest.approx(0.82)
    assert set(by_id["authority_impersonation"].sources) == {"rules", "llm"}
    assert by_id["false_urgency"].confidence == pytest.approx(0.60)
    assert set(by_id["false_urgency"].sources) == {"rules", "ml"}

    # Test guardrail fallback when summary contains forbidden text
    unsafe_sign = ScamSign(
        id="false_urgency",
        name={"fr": "C'est une arnaque", "ru": "Это мошенничество"},
        short_explanation={"fr": "Contacte la police", "ru": "Обратись в полицию"},
        full_explanation={"fr": "Neutre", "ru": "Нейтрально"},
        recommended_scenario_id="fake_support_block",
    )
    fake_kb = KnowledgeBase([unsafe_sign], kb.list_scenarios(), kb._messages)
    safe_pipeline = DetectionPipeline(
        kb=fake_kb,
        rule_detector=StubRules(),
        ml_detector=MLDetector(None),
        llm_detector=OptionalLLMDetector(False, "", "", None, 5.0),
        guardrails=GuardrailFilter(),
        threshold=0.50,
    )
    safe_res = await safe_pipeline.analyze("test message", "fr")
    assert safe_res.silence is False
    assert safe_res.neutral_summary == kb.t("alert_fallback_safe", "fr")


def test_train_ml_cli_outputs_model(tmp_path: Path) -> None:
    import subprocess
    import sys

    cli_out = tmp_path / "cli_model.joblib"
    proc = subprocess.run(
        [sys.executable, "-m", "scam_guard.core.detection.train_ml", "--output", str(cli_out)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert cli_out.is_file()
    assert "Trained ML model saved" in proc.stdout


@pytest.mark.asyncio
async def test_ru_scam_message_returns_safe_alert(trained_model_path: Path) -> None:
    kb = load_knowledge_base()
    pipeline = DetectionPipeline(
        kb=kb,
        rule_detector=RuleDetector(),
        ml_detector=MLDetector(trained_model_path),
        llm_detector=OptionalLLMDetector(False, "", "", None, 5.0),
        guardrails=GuardrailFilter(),
        threshold=0.55,
    )
    ru_scam = (
        "Срочно! Служба поддержки: вы выиграли бесплатные скины, "
        "перейди по ссылке http://clck.ru/win и пришли код из СМС!"
    )
    res = await pipeline.analyze(ru_scam, "ru")
    assert res.silence is False
    assert res.has_signs is True
    assert 1 <= len(res.detected_signs) <= 4
    assert res.neutral_summary is not None
    assert GuardrailFilter().is_safe(res.neutral_summary)
