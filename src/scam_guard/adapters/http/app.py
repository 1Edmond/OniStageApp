from __future__ import annotations

import time
from collections import deque
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from scam_guard.adapters.http.routes import build_api_router
from scam_guard.config import Settings
from scam_guard.core.service import ScamGuardService

WEBAPP_DIR = Path(__file__).resolve().parents[2] / "webapp"


class ApiRateLimitMiddleware(BaseHTTPMiddleware):
    """Per-client in-memory rate limiter protecting the versioned API."""

    def __init__(self, app: Any, *, max_requests: int, window_seconds: float = 60.0) -> None:
        super().__init__(app)
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._request_count = 0

    async def dispatch(self, request: Request, call_next: Any) -> Any:
        if request.url.path.startswith("/api/v1"):
            client = request.client.host if request.client is not None else "unknown"
            now = time.monotonic()
            hits = self._hits.setdefault(client, deque())
            while hits and now - hits[0] >= self._window_seconds:
                hits.popleft()
            if len(hits) >= self._max_requests:
                return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})
            hits.append(now)
            self._request_count += 1
            if self._request_count % 1000 == 0:
                self._prune_stale_clients(now)
        return await call_next(request)

    def _prune_stale_clients(self, now: float) -> None:
        stale = [
            client
            for client, hits in self._hits.items()
            if not hits or now - hits[-1] >= self._window_seconds
        ]
        for client in stale:
            del self._hits[client]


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
    app.add_middleware(
        ApiRateLimitMiddleware,
        max_requests=settings.api_rate_limit_per_minute,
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
