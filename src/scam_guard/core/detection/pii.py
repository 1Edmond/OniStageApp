from __future__ import annotations

import re

_URL_QUERY_RE = re.compile(r"(https?://[^\s?#]+)\?[^\s#]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+\d[\d\s\-().]{7,16}\d|(?:\b8|0[1-9])(?:[\s\-().]*\d){8,10})(?!\w)"
)
_USER_RE = re.compile(r"(?<![A-Za-z0-9._%+-])@[A-Za-z0-9_]{2,64}\b")


def _mask_card(match: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", match.group(0))
    if 13 <= len(digits) <= 19:
        return "[CARD]"
    return match.group(0)


class PIIScrubber:
    """Masks personally identifiable tokens before optional external LLM calls."""

    def scrub(self, text: str) -> str:
        """Replace emails, card numbers, phone numbers, @usernames, and URL query tokens."""
        if not text:
            return text

        scrubbed = _URL_QUERY_RE.sub(r"\1?[TOKEN]", text)
        scrubbed = _EMAIL_RE.sub("[EMAIL]", scrubbed)
        scrubbed = _CARD_RE.sub(_mask_card, scrubbed)
        scrubbed = _PHONE_RE.sub("[PHONE]", scrubbed)
        scrubbed = _USER_RE.sub("[USER]", scrubbed)
        return scrubbed
