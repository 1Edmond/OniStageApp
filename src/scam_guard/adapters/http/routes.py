from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from pydantic import BaseModel, Field

from scam_guard.adapters.http.auth import InitDataError, verify_telegram_init_data
from scam_guard.config import Settings
from scam_guard.core.schemas import (
    AnalyzeRequest,
    AnalyzeResult,
    Language,
    ScamSign,
    ScenarioOverview,
    SimulationProgress,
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


def _simulator_error_to_http(exc: SimulatorError) -> HTTPException:
    detail = str(exc)
    if "Unknown scenario" in detail or "Unknown session" in detail:
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=detail)
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=detail)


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

    @router.get("/health")
    async def get_health() -> dict[str, object]:
        return {
            "status": "ok",
            "ml_loaded": ml_loaded,
            "active_adapters": adapters_list,
        }

    @router.get("/signs", response_model=list[ScamSign])
    async def list_signs(lang: Annotated[Language, Query()] = "ru") -> list[ScamSign]:
        return await service.list_signs(lang)

    @router.get("/scenarios", response_model=list[ScenarioOverview])
    async def list_scenarios(lang: Annotated[Language, Query()] = "ru") -> list[ScenarioOverview]:
        return await service.list_scenarios(lang)

    @router.post("/simulator/start", response_model=SimulationProgress)
    async def start_simulator(payload: StartSimulatorRequest) -> SimulationProgress:
        try:
            return await service.start_simulation(payload.scenario_id, payload.lang)
        except SimulatorError as exc:
            raise _simulator_error_to_http(exc) from exc

    @router.post("/simulator/answer", response_model=SimulationProgress)
    async def answer_simulator(payload: AnswerSimulatorRequest) -> SimulationProgress:
        try:
            return await service.answer_simulation(payload.session_id, payload.choice_id)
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
