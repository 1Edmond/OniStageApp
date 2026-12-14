from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI

from scam_guard.adapters.base import MessengerAdapter
from scam_guard.adapters.http.app import create_app
from scam_guard.adapters.max.adapter import MaxAdapter
from scam_guard.adapters.router import EventRouter
from scam_guard.adapters.scheduler import ReminderScheduler
from scam_guard.adapters.storage.sqlite_repo import SQLiteRepository
from scam_guard.adapters.telegram.adapter import TelegramAdapter
from scam_guard.config import Settings
from scam_guard.core.detection import (
    DetectionPipeline,
    GuardrailFilter,
    MLDetector,
    OptionalLLMDetector,
    RuleDetector,
)
from scam_guard.core.detection.train_ml import train_and_save_model
from scam_guard.core.knowledge.loader import load_knowledge_base
from scam_guard.core.privacy import PrivacyCrypto, PrivacyLogFilter
from scam_guard.core.schemas import Platform
from scam_guard.core.service import ScamGuardService
from scam_guard.core.simulator.engine import SimulatorEngine

_LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"


def _attach_privacy_filter(target: logging.Logger | logging.Handler) -> None:
    if not any(isinstance(existing, PrivacyLogFilter) for existing in target.filters):
        target.addFilter(PrivacyLogFilter())


def configure_logging() -> None:
    """Configure application logging and attach 152-FZ PrivacyLogFilter idempotently."""
    logging.basicConfig(level=logging.INFO, format=_LOG_FORMAT)
    root_logger = logging.getLogger()
    for handler in root_logger.handlers:
        _attach_privacy_filter(handler)
    _attach_privacy_filter(logging.getLogger("scam_guard"))


def create_configured_app(
    settings: Settings | None = None,
    train_if_missing: bool = True,
) -> FastAPI:
    """Wire core services, conditional messenger adapters, and FastAPI lifecycle."""
    configure_logging()
    resolved_settings = settings if settings is not None else Settings()
    resolved_settings.validate_runtime()

    kb = load_knowledge_base()

    if train_if_missing and not resolved_settings.ml_model_path.exists():
        train_and_save_model(output_path=resolved_settings.ml_model_path)

    ml_detector = MLDetector(resolved_settings.ml_model_path)
    rule_detector = RuleDetector()
    llm_detector = OptionalLLMDetector(
        enabled=resolved_settings.llm_enabled,
        base_url=resolved_settings.llm_base_url,
        model=resolved_settings.llm_model,
        api_key=resolved_settings.llm_api_key,
        timeout_seconds=resolved_settings.llm_timeout_seconds,
    )
    guardrails = GuardrailFilter()
    pipeline = DetectionPipeline(
        kb=kb,
        rule_detector=rule_detector,
        ml_detector=ml_detector,
        llm_detector=llm_detector,
        guardrails=guardrails,
        threshold=resolved_settings.detection_threshold,
    )

    crypto = PrivacyCrypto(
        secret_salt=resolved_settings.privacy_secret_salt,
        encryption_key=resolved_settings.privacy_encryption_key,
    )
    repo = SQLiteRepository(resolved_settings.database_path)
    simulator = SimulatorEngine(kb=kb, repo=repo)
    service = ScamGuardService(
        kb=kb,
        pipeline=pipeline,
        simulator=simulator,
        repo=repo,
        crypto=crypto,
        group_cooldown_seconds=resolved_settings.group_cooldown_seconds,
        simulation_session_ttl_days=resolved_settings.simulation_session_ttl_days,
    )
    router = EventRouter(
        service=service,
        kb=kb,
        webapp_url=resolved_settings.webapp_public_url,
        guardrails=guardrails,
    )

    adapters: dict[Platform, MessengerAdapter] = {}
    active_adapters: list[str] = []

    if resolved_settings.telegram_bot_token and resolved_settings.telegram_bot_token.strip():
        adapters["telegram"] = TelegramAdapter(
            token=resolved_settings.telegram_bot_token.strip(),
            router=router,
        )
        active_adapters.append("telegram")

    if resolved_settings.max_bot_token and resolved_settings.max_bot_token.strip():
        adapters["max"] = MaxAdapter(
            token=resolved_settings.max_bot_token.strip(),
            base_url=resolved_settings.max_api_base_url,
            router=router,
        )
        active_adapters.append("max")

    scheduler = ReminderScheduler(service=service, adapters=adapters)
    app_logger = logging.getLogger("scam_guard.main")

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await repo.init()
        try:
            await service.purge_stale_anonymous_sessions()
        except Exception:
            app_logger.exception("stale_sessions_purge_failed")
        try:
            if adapters:
                for adapter in adapters.values():
                    await adapter.start()
                await scheduler.start()
            yield
        finally:
            try:
                await scheduler.stop()
            except Exception:
                app_logger.exception("scheduler_stop_failed")
            for platform, adapter in adapters.items():
                try:
                    await adapter.stop()
                except Exception:
                    app_logger.exception("adapter_stop_failed platform=%s", platform)

    return create_app(
        service=service,
        settings=resolved_settings,
        ml_loaded=ml_detector.is_loaded,
        active_adapters=active_adapters,
        lifespan=lifespan,
    )


def run() -> None:
    """CLI entrypoint starting the configured Scam Guard application via Uvicorn."""
    configure_logging()
    settings = Settings()
    app = create_configured_app(settings)
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        log_config=None,
    )


if __name__ == "__main__":
    run()
