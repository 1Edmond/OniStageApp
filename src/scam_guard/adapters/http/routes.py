import json
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status
from pydantic import BaseModel, Field

from scam_guard.adapters.http.auth import InitDataError, verify_telegram_init_data
from scam_guard.config import Settings
from scam_guard.core.schemas import (
    AnalyzeRequest,
    AnalyzeResult,
    Language,
    ScamSignView,
    ScenarioOverview,
    SimulationProgress,
    UserPreferences,
    UserSettingsView,
)
from scam_guard.core.service import ScamGuardService
from scam_guard.core.simulator.engine import SimulatorError


class StartSimulatorRequest(BaseModel):
    """Input payload to start a bilingual educational simulator session."""

    scenario_id: str = Field(min_length=1)
    lang: Language = "ru"


class AnswerSimulatorRequest(BaseModel):
    """Input payload to submit a user choice during a simulation."""

    session_id: str = Field(min_length=1)
    choice_id: str = Field(min_length=1)


class UserSettingsUpdate(BaseModel):
    """Partial preferences update sent by the Mini App settings tab."""

    lang: Language | None = None
    consent_given: bool | None = None
    paused: bool | None = None
    reminders_enabled: bool | None = None


def _simulator_error_to_http(exc: SimulatorError) -> HTTPException:
    detail = str(exc)
    if "Unknown scenario" in detail or "Unknown session" in detail:
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=detail)
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)


def _auth_user_id(auth: dict[str, str] | None) -> str | None:
    if not auth:
        return None
    raw_user = auth.get("user")
    if not raw_user:
        return None
    try:
        user_id = json.loads(raw_user).get("id")
    except (ValueError, AttributeError, TypeError):
        return None
    if user_id is None:
        return None
    return str(user_id)


def _auth_user_hash(
    service: ScamGuardService,
    auth: dict[str, str] | None,
) -> str | None:
    raw_user_id = _auth_user_id(auth)
    if raw_user_id is None:
        return None
    return service.hash_user("telegram", raw_user_id)


def _settings_view(user: UserPreferences) -> UserSettingsView:
    return UserSettingsView(
        lang=user.lang,
        consent_given=user.consent_given,
        paused=user.paused,
        reminders_enabled=user.reminders_enabled,
    )


def build_api_router(
    service: ScamGuardService,
    settings: Settings,
    ml_loaded: bool = False,
    active_adapters: list[str] | None = None,
) -> APIRouter:
    """Build the versioned REST API router mounted at /api/v1."""
    router = APIRouter(prefix="/api/v1")
    adapters_list = list(active_adapters or [])

    async def require_telegram_auth(
        x_telegram_init_data: Annotated[
            str | None,
            Header(alias="X-Telegram-Init-Data"),
        ] = None,
    ) -> dict[str, str] | None:
        if not settings.allow_anonymous_webapp:
            if not settings.telegram_bot_token or not settings.telegram_bot_token.strip():
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=(
                        "Telegram authentication is not configured; "
                        "set TELEGRAM_BOT_TOKEN or ALLOW_ANONYMOUS_WEBAPP=true"
                    ),
                )
            if not x_telegram_init_data:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Missing X-Telegram-Init-Data header",
                )
            try:
                return verify_telegram_init_data(
                    x_telegram_init_data,
                    settings.telegram_bot_token.strip(),
                )
            except InitDataError as exc:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=str(exc),
                ) from exc
        return None

    async def require_user_identity(
        auth: Annotated[dict[str, str] | None, Depends(require_telegram_auth)],
    ) -> tuple[str, str]:
        raw_user_id = _auth_user_id(auth)
        if raw_user_id is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Telegram authentication required to manage settings",
            )
        return service.hash_user("telegram", raw_user_id), raw_user_id

    @router.get("/me", response_model=UserSettingsView)
    async def get_my_settings(
        identity: Annotated[tuple[str, str], Depends(require_user_identity)],
        lang: Annotated[Language, Query()] = "ru",
    ) -> UserSettingsView:
        user_hash, raw_user_id = identity
        user = await service.get_user_by_hash(user_hash)
        if user is None:
            user = await service.get_or_create_user("telegram", raw_user_id, default_lang=lang)
        return _settings_view(user)

    @router.patch("/me", response_model=UserSettingsView)
    async def update_my_settings(
        payload: UserSettingsUpdate,
        identity: Annotated[tuple[str, str], Depends(require_user_identity)],
    ) -> UserSettingsView:
        user_hash, raw_user_id = identity
        user = await service.get_user_by_hash(user_hash)
        if user is None:
            user = await service.get_or_create_user("telegram", raw_user_id)
        if payload.consent_given is not None:
            if not payload.consent_given:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Consent cannot be revoked; delete your data instead",
                )
            user = await service.grant_consent(user_hash)
        if payload.lang is not None:
            user = await service.set_language(user_hash, payload.lang)
        if payload.paused is not None:
            user = await service.set_pause(user_hash, payload.paused)
        if payload.reminders_enabled is not None:
            user = await service.set_reminders(user_hash, payload.reminders_enabled, raw_user_id)
        return _settings_view(user)

    @router.delete("/me", status_code=status.HTTP_204_NO_CONTENT)
    async def delete_my_settings(
        identity: Annotated[tuple[str, str], Depends(require_user_identity)],
    ) -> Response:
        user_hash, _raw_user_id = identity
        await service.delete_my_data(user_hash)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @router.get("/health")
    async def get_health() -> dict[str, object]:
        return {
            "status": "ok",
            "ml_loaded": ml_loaded,
            "active_adapters": adapters_list,
        }

    @router.get("/signs", response_model=list[ScamSignView])
    async def list_signs(lang: Annotated[Language, Query()] = "ru") -> list[ScamSignView]:
        signs = await service.list_signs(lang)
        return [
            ScamSignView(
                id=sign.id,
                name=sign.name[lang],
                short_explanation=sign.short_explanation[lang],
                full_explanation=sign.full_explanation[lang],
                recommended_scenario_id=sign.recommended_scenario_id,
            )
            for sign in signs
        ]

    @router.get("/scenarios", response_model=list[ScenarioOverview])
    async def list_scenarios(lang: Annotated[Language, Query()] = "ru") -> list[ScenarioOverview]:
        return await service.list_scenarios(lang)

    @router.post("/simulator/start", response_model=SimulationProgress)
    async def start_simulator(
        payload: StartSimulatorRequest,
        auth: Annotated[dict[str, str] | None, Depends(require_telegram_auth)],
    ) -> SimulationProgress:
        try:
            return await service.start_simulation(
                payload.scenario_id,
                payload.lang,
                user_hash=_auth_user_hash(service, auth),
            )
        except SimulatorError as exc:
            raise _simulator_error_to_http(exc) from exc

    @router.post("/simulator/answer", response_model=SimulationProgress)
    async def answer_simulator(
        payload: AnswerSimulatorRequest,
        auth: Annotated[dict[str, str] | None, Depends(require_telegram_auth)],
    ) -> SimulationProgress:
        try:
            return await service.answer_simulation(
                payload.session_id,
                payload.choice_id,
                user_hash=_auth_user_hash(service, auth),
            )
        except SimulatorError as exc:
            raise _simulator_error_to_http(exc) from exc

    @router.post("/analyze", response_model=AnalyzeResult)
    async def analyze_message(
        payload: AnalyzeRequest,
        _auth: Annotated[dict[str, str] | None, Depends(require_telegram_auth)],
    ) -> AnalyzeResult:
        lang: Language = payload.lang or "ru"
        return await service.analyze_on_demand(payload.text, lang)

    return router
