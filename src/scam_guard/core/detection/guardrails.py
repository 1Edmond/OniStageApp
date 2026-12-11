from __future__ import annotations

import re
import unicodedata

from scam_guard.core.schemas import Language

_FORBIDDEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Absolute scam assertions (FR & RU)
    re.compile(r"\bc['’]est\s+(?:\w+\s+){0,2}une\s+arnaque\b", re.IGNORECASE),
    re.compile(r"\bil s['’]agit d['’]une arnaque\b", re.IGNORECASE),
    re.compile(r"\barnaque confirm[ée]e\b", re.IGNORECASE),
    re.compile(r"\bэто мошенничеств\w*", re.IGNORECASE),
    re.compile(r"\bэто обман\b", re.IGNORECASE),
    re.compile(r"\bточно мошенник\w*", re.IGNORECASE),
    # Requests for codes, passwords, cards, or payments (FR & RU)
    re.compile(
        r"\b(?:envoie|envoyez|donne|donnez|transmets|transmettez)(?:-moi)?\s+(?:le|ton|votre|un)?\s*(?:code|mot de passe|num[ée]ro de carte)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:donne|donnez)(?:-moi)?\s+.*?\bmot de passe\b", re.IGNORECASE),
    re.compile(r"\b(?:paye|paie)(?:z)?\b", re.IGNORECASE),
    re.compile(
        r"\b(?:пришли|отправь|сообщи|передай|назови|введи)(?:те)?\s+(?:свой\s+|ваш\s+|мне\s+)?(?:код|пароль|пин)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bоплати(?:те)?\b", re.IGNORECASE),
    re.compile(r"\bпереведи(?:те)?\s+деньги\b", re.IGNORECASE),
    # Out-of-scope victim support / incident reporting (FR & RU)
    re.compile(r"\bpolice\b", re.IGNORECASE),
    re.compile(r"\bgendarmerie\b", re.IGNORECASE),
    re.compile(r"\b(?:porte|d[ée]pose)[rz]?\s+(?:une\s+)?plainte\b", re.IGNORECASE),
    re.compile(r"\bsignale[rz]?\b", re.IGNORECASE),
    re.compile(r"\bbloque[rz]?\s+(?:ta|la|votre)\s+carte\b", re.IGNORECASE),
    re.compile(
        r"\b(?:bloquez?|il faut bloquer|tu dois bloquer|vous devez bloquer)\s+(?:ton|votre|le)\s+compte\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bcontacte[rz]?\s+(?:ta|la|votre)\s+banque\b", re.IGNORECASE),
    re.compile(
        r"\b(?:parle|pr[ée]v(?:enir|iens|enez)|contacte|dis)[rz]?\b.{0,25}\b(?:parents?|l['’]?[ée]cole|prof(?:esseur)?)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bмвд\b", re.IGNORECASE),
    re.compile(r"\bроскомнадзор\w*", re.IGNORECASE),
    re.compile(r"\bполици\w*", re.IGNORECASE),
    re.compile(r"\bпожалуйся\b", re.IGNORECASE),
    re.compile(r"\bзаблокируй(?:те)?\s+карт\w*", re.IGNORECASE),
    re.compile(
        r"\bзаблокируй(?:те)?\s+(?:свой\s+|ваш\s+)?(?:аккаунт\w*|профил\w*|уч[её]тн\w*\s+запис\w*)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bобрати(?:сь|тесь)\s+в\s+банк\w*", re.IGNORECASE),
    re.compile(
        r"\b(?:расскажи|сообщи|обрати(?:сь|тесь))\b.{0,25}\b(?:родител\w*|учител\w*|в школу|в полици\w*|в мвд)\b",
        re.IGNORECASE,
    ),
)


class GuardrailFilter:
    """Enforces educational tone and out-of-scope content restrictions on outputs."""

    def is_safe(self, text: str) -> bool:
        """Return True iff text contains none of the forbidden phrases."""
        normalized = unicodedata.normalize("NFKC", text)
        return not any(pattern.search(normalized) for pattern in _FORBIDDEN_PATTERNS)

    def validate_and_sanitize(self, text: str, fallback: str, lang: Language) -> str:
        """Return text if safe; otherwise validate and return the neutral fallback."""
        _ = lang
        if self.is_safe(text):
            return text
        if not self.is_safe(fallback):
            raise ValueError("Fallback text itself violates output guardrails")
        return fallback
