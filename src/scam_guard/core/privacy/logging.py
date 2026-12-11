import logging
import re

_KV_SENSITIVE_RE = re.compile(
    r"""(?i)\b(chat_id|user_id|raw_user_id|raw_chat_id|text|message)\b(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|\S+)"""
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD_RE = re.compile(r"(?<!\d)(?:\d{4}[ -]?){3}\d{1,7}(?!\d)")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+[\d\s().-]{7,18}\d|(?:7|8)[\s().-]?\(?\d{3}\)?[\s().-]?\d{3}[\s().-]?\d{2}[\s().-]?\d{2})(?!\w)"
)
_HANDLE_RE = re.compile(r"(?<![A-Za-z0-9._%+-])@[A-Za-z0-9_]{3,}")


def sanitize_log_text(value: str) -> str:
    """Redact PII, user/chat identifiers, and message text from a log string."""
    cleaned = _KV_SENSITIVE_RE.sub(r"\1\2[REDACTED]", value)
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    cleaned = _CARD_RE.sub("[REDACTED_CARD]", cleaned)
    cleaned = _PHONE_RE.sub("[REDACTED_PHONE]", cleaned)
    cleaned = _HANDLE_RE.sub("[REDACTED_HANDLE]", cleaned)
    return cleaned


class PrivacyLogFilter(logging.Filter):
    """Logging filter that strips PII and message payloads before emission."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except (TypeError, ValueError):
            rendered = str(record.msg)
        record.msg = sanitize_log_text(rendered)
        record.args = None
        if record.exc_info and not record.exc_text:
            if isinstance(record.exc_info, tuple) and not any(record.exc_info):
                record.exc_info = None
            else:
                record.exc_text = logging.Formatter().formatException(record.exc_info)
                record.exc_info = None
        if record.exc_text:
            record.exc_text = sanitize_log_text(record.exc_text)
        return True
