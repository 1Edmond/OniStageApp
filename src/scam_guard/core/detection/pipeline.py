from __future__ import annotations

from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.llm import OptionalLLMDetector
from scam_guard.core.detection.ml_model import MLDetector
from scam_guard.core.detection.rules import RuleDetector
from scam_guard.core.knowledge.loader import KnowledgeBase
from scam_guard.core.schemas import (
    AnalyzeResult,
    DetectedSign,
    DetectionSource,
    Language,
)

_CONFIRM_THRESHOLD = 0.35
_MAX_SIGNS = 4


class DetectionPipeline:
    """Hybrid 3-stage detection pipeline (Rules + Local ML + Optional LLM) with silence by default."""

    def __init__(
        self,
        kb: KnowledgeBase,
        rule_detector: RuleDetector,
        ml_detector: MLDetector,
        llm_detector: OptionalLLMDetector,
        guardrails: GuardrailFilter,
        threshold: float = 0.55,
    ) -> None:
        self._kb = kb
        self._rule_detector = rule_detector
        self._ml_detector = ml_detector
        self._llm_detector = llm_detector
        self._guardrails = guardrails
        self._threshold = threshold

    async def analyze(self, text: str, lang: Language) -> AnalyzeResult:
        """Analyze a message and return up to 4 explained signs, or silence=True when safe."""
        if not text or not text.strip():
            return AnalyzeResult(has_signs=False, detected_signs=[], silence=True)

        rule_scores = self._rule_detector.score(text)
        ml_scores = self._ml_detector.score(text)
        llm_scores = await self._llm_detector.score(text)

        candidates: list[DetectedSign] = []
        for sign in self._kb.list_signs():
            sid = sign.id
            r = rule_scores.get(sid, 0.0)
            m = ml_scores.get(sid, 0.0)
            l = llm_scores.get(sid, 0.0) if self._llm_detector.enabled else 0.0

            if self._llm_detector.enabled:
                combined = max(r, 0.85 * m, 0.90 * l)
                stage_scores: tuple[tuple[DetectionSource, float], ...] = (
                    ("rules", r),
                    ("ml", m),
                    ("llm", l),
                )
            else:
                combined = max(r, 0.85 * m)
                stage_scores = (("rules", r), ("ml", m))

            confirm_count = sum(1 for _, val in stage_scores if val >= _CONFIRM_THRESHOLD)
            if confirm_count >= 2:
                combined = min(1.0, combined + 0.10)

            combined = round(combined, 4)
            if combined < self._threshold:
                continue

            sources = [src for src, val in stage_scores if val >= _CONFIRM_THRESHOLD]
            if not sources:
                sources = [src for src, val in stage_scores if val > 0.0]

            candidates.append(
                DetectedSign(
                    sign_id=sid,
                    confidence=combined,
                    sources=sources,
                    name=sign.name[lang],
                    short_explanation=sign.short_explanation[lang],
                    full_explanation=sign.full_explanation[lang],
                    recommended_scenario_id=sign.recommended_scenario_id,
                )
            )

        candidates.sort(key=lambda item: item.confidence, reverse=True)
        detected = candidates[:_MAX_SIGNS]
        if not detected:
            return AnalyzeResult(has_signs=False, detected_signs=[], silence=True)

        header = self._kb.t("alert_header", lang, count=len(detected))
        lines = [header, *(f"• {item.name} — {item.short_explanation}" for item in detected)]
        raw_summary = "\n".join(lines)
        fallback = self._kb.t("alert_fallback_safe", lang)
        safe_summary = self._guardrails.validate_and_sanitize(raw_summary, fallback, lang)

        return AnalyzeResult(
            has_signs=True,
            detected_signs=detected,
            neutral_summary=safe_summary,
            silence=False,
        )
