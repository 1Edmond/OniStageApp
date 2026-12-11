from __future__ import annotations

import json
import logging
import math

import httpx

from scam_guard.core.detection.pii import PIIScrubber
from scam_guard.core.detection.train_ml import ALL_SIGN_IDS

logger = logging.getLogger(__name__)

_MAX_INPUT_CHARS = 10_000
_VALID_SIGN_IDS = frozenset(ALL_SIGN_IDS)
_SYSTEM_PROMPT = (
    "You are an educational scam-sign classifier. Analyze the scrubbed message and "
    "return ONLY a JSON object mapping relevant sign IDs from this exact list to "
    "confidence scores between 0.0 and 1.0: "
    f"{', '.join(ALL_SIGN_IDS)}. "
    "Do not include explanations or any text outside the JSON object."
)


class OptionalLLMDetector:
    """Optional OpenAI-compatible LLM sign scorer with strict PII scrubbing and silent fallback."""

    def __init__(
        self,
        enabled: bool,
        base_url: str,
        model: str,
        api_key: str | None,
        timeout_seconds: float,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.enabled: bool = enabled
        self._base_url = base_url
        self._model = model
        self._api_key = api_key
        self._timeout_seconds = timeout_seconds
        self._transport = transport
        self._scrubber = PIIScrubber()

    async def score(self, text: str) -> dict[str, float]:
        """Scrub PII and query the configured LLM endpoint, returning {} on disable or error."""
        if not self.enabled or not self._base_url.strip() or not text or not text.strip():
            return {}

        scrubbed = self._scrubber.scrub(text[:_MAX_INPUT_CHARS])
        url = f"{self._base_url.rstrip('/')}/chat/completions"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        payload = {
            "model": self._model,
            "temperature": 0.0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user", "content": scrubbed},
            ],
        }

        try:
            async with httpx.AsyncClient(
                timeout=self._timeout_seconds,
                transport=self._transport,
            ) as client:
                response = await client.post(url, headers=headers, json=payload)
            response.raise_for_status()
            data = response.json()
            content = data["choices"][0]["message"]["content"]
            parsed = json.loads(content) if isinstance(content, str) else content
            if not isinstance(parsed, dict):
                return {}

            scores: dict[str, float] = {}
            for sign_id, raw_val in parsed.items():
                if sign_id not in _VALID_SIGN_IDS or isinstance(raw_val, bool):
                    continue
                val = float(raw_val)
                if not math.isfinite(val):
                    continue
                scores[sign_id] = round(max(0.0, min(1.0, val)), 4)
            return scores
        except (
            httpx.HTTPError,
            TimeoutError,
            json.JSONDecodeError,
            ValueError,
            KeyError,
            IndexError,
            TypeError,
        ):
            logger.warning("Optional LLM detector failed; falling back to local stages.")
            return {}
