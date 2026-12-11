from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from scam_guard.adapters.http.routes import build_api_router
from scam_guard.config import Settings
from scam_guard.core.service import ScamGuardService

WEBAPP_DIR = Path(__file__).resolve().parents[2] / "webapp"


def create_app(
    service: ScamGuardService,
    settings: Settings,
    ml_loaded: bool = False,
    active_adapters: list[str] | None = None,
    lifespan: Any = None,
) -> FastAPI:
    """Create the FastAPI application serving /api/v1 and the Telegram Mini App."""
    app = FastAPI(
        title="Scam Guard API",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.include_router(
        build_api_router(
            service=service,
            settings=settings,
            ml_loaded=ml_loaded,
            active_adapters=active_adapters,
        )
    )
    app.mount("/static", StaticFiles(directory=str(WEBAPP_DIR)), name="webapp-static")

    @app.get("/", include_in_schema=False)
    async def serve_webapp() -> FileResponse:
        return FileResponse(WEBAPP_DIR / "index.html")

    return app
