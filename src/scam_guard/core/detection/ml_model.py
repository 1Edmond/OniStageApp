from __future__ import annotations

import logging
import pickle
from pathlib import Path
from typing import Any

import joblib

logger = logging.getLogger(__name__)

_MAX_INPUT_CHARS = 10_000


class MLDetector:
    """Local TF-IDF + LogisticRegression multi-label detector for the 12 scam signs."""

    def __init__(self, model_path: Path | None = None) -> None:
        self.is_loaded: bool = False
        self._pipeline: Any = None
        self._classes: tuple[str, ...] = ()

        if model_path is not None and model_path.is_file():
            try:
                bundle = joblib.load(model_path)
                self._pipeline = bundle["pipeline"]
                self._classes = tuple(bundle["classes"])
                self.is_loaded = True
            except (OSError, ValueError, KeyError, TypeError, EOFError, pickle.UnpicklingError):
                logger.warning("Failed to load local ML model; ML stage disabled.")
                self._pipeline = None
                self._classes = ()
                self.is_loaded = False

    def score(self, text: str) -> dict[str, float]:
        """Return per-sign probability scores in [0.0, 1.0], or {} when unloaded/blank."""
        if not self.is_loaded or self._pipeline is None or not text or not text.strip():
            return {}

        bounded = text[:_MAX_INPUT_CHARS]
        probs = self._pipeline.predict_proba([bounded])[0]
        return {
            sign_id: round(max(0.0, min(1.0, float(prob))), 4)
            for sign_id, prob in zip(self._classes, probs)
        }
