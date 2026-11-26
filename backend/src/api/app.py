import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config as AlembicConfig
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from src.api import routes
from src.api.routes import router as api_router
from src.api.websocket import router as ws_router
from src.core.advanced_scanner import SCANNER
from src.utils.config import CONFIG


def _upgrade_schema() -> None:
    config = AlembicConfig(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", CONFIG.database_url.replace("%", "%%"))
    command.upgrade(config, "head")


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    if CONFIG.database_url.startswith("postgresql+asyncpg://"):
        await asyncio.to_thread(_upgrade_schema)
    await routes.DB.initialize()
    yield
    await routes.DB.close()


app = FastAPI(title="Passive Web Vulnerability Scanner", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=CONFIG.allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def mark_deprecated_api_aliases(
    request: Request, call_next: RequestResponseEndpoint
) -> Response:
    response = await call_next(request)
    if request.url.path.startswith("/api/") and not request.url.path.startswith("/api/v1/"):
        response.headers["Deprecation"] = "true"
    return response


app.include_router(api_router)
app.include_router(ws_router)


@app.get("/")
def root() -> dict[str, str | int]:
    summary = SCANNER.checks_summary()
    return {
        "name": "Passive Web Vulnerability Scanner",
        "version": "1.0.0",
        "checks": summary["total_checks"],
        "tiers": summary["tier_count"],
    }
