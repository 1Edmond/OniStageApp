from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application runtime configuration loaded from environment and .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = Field(default="development")
    host: str = Field(default="0.0.0.0")
    port: int = Field(default=8000, ge=1, le=65535)

    privacy_secret_salt: str = Field(default="")
    privacy_encryption_key: str | None = Field(default=None)

    database_path: Path = Field(default=Path("./data/scam_guard.db"))

    telegram_bot_token: str | None = Field(default=None)
    webapp_public_url: str | None = Field(default=None)
    max_bot_token: str | None = Field(default=None)
    max_api_base_url: str = Field(default="https://platform-api.max.ru")

    detection_threshold: float = Field(default=0.55, ge=0.1, le=0.95)
    ml_model_path: Path = Field(default=Path("src/scam_guard/core/detection/model.joblib"))
    group_cooldown_seconds: int = Field(default=60, ge=0)
    simulation_session_ttl_days: int = Field(default=7, ge=1, le=90)
    api_rate_limit_per_minute: int = Field(default=600, ge=1, le=10000)

    llm_enabled: bool = Field(default=False)
    llm_base_url: str = Field(default="http://localhost:11434/v1")
    llm_model: str = Field(default="qwen2.5:3b")
    llm_api_key: str | None = Field(default=None)
    llm_timeout_seconds: float = Field(default=5.0, gt=0.5, le=30.0)

    allow_anonymous_webapp: bool = Field(default=False)

    def validate_runtime(self) -> None:
        """Fail fast if mandatory 152-FZ pseudonymization secrets are missing or unsafe."""
        if not self.privacy_secret_salt or not self.privacy_secret_salt.strip():
            raise ValueError(
                "PRIVACY_SECRET_SALT must be set and non-empty for 152-FZ pseudonymization."
            )
        if self.app_env.strip().lower() == "production" and "change-me" in self.privacy_secret_salt:
            raise ValueError(
                "PRIVACY_SECRET_SALT must not use the default placeholder in production."
            )
