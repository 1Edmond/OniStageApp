from __future__ import annotations

import hashlib
import hmac
import time
from urllib.parse import parse_qsl


class InitDataError(ValueError):
    """Raised when Telegram WebApp initData is missing, malformed, expired, or invalid."""


def verify_telegram_init_data(
    init_data: str,
    bot_token: str,
    max_age_seconds: int = 86400,
) -> dict[str, str]:
    """Verify Telegram Mini App initData HMAC-SHA256 signature and freshness."""
    if not init_data or not init_data.strip():
        raise InitDataError("Missing initData")
    if not bot_token:
        raise InitDataError("Missing bot token for initData verification")

    pairs = parse_qsl(init_data, keep_blank_values=True)
    data = dict(pairs)

    received_hash = data.get("hash")
    if not received_hash:
        raise InitDataError("Missing hash in initData")

    auth_date_raw = data.get("auth_date")
    if not auth_date_raw:
        raise InitDataError("Missing auth_date in initData")

    try:
        auth_date = int(auth_date_raw)
    except ValueError as exc:
        raise InitDataError("Invalid auth_date in initData") from exc

    age_seconds = time.time() - auth_date
    if age_seconds > max_age_seconds or age_seconds < -60:
        raise InitDataError("Expired or invalid auth_date in initData")

    data_check_string = "\n".join(
        f"{key}={value}" for key, value in sorted((k, v) for k, v in pairs if k != "hash")
    )
    secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
    expected_hash = hmac.new(
        secret_key,
        data_check_string.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(expected_hash, received_hash):
        raise InitDataError("Invalid initData signature")

    return data
