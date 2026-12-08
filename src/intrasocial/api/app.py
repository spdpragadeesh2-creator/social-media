"""FastAPI application factory for IntraSocial."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from intrasocial.api.routes import auth, integrations, messages, posts, users
from intrasocial.config import Settings, get_settings
from intrasocial.security import SecurityError
from intrasocial.services import WebhookDispatcher
from intrasocial.storage import Database


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db = Database(resolved_settings.db_path)
        await db.connect()
        app.state.db = db
        app.state.settings = resolved_settings
        app.state.webhook_dispatcher = WebhookDispatcher()
        try:
            yield
        finally:
            await db.close()

    app = FastAPI(
        title="IntraSocial REST API",
        version="1.0.0",
        description="LAN-based internal social media platform with E2EE messaging and external integrations.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.exception_handler(SecurityError)
    async def handle_security_error(request: Request, exc: SecurityError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"detail": str(exc)})

    app.include_router(auth.router)
    app.include_router(users.router)
    app.include_router(posts.router)
    app.include_router(messages.router)
    app.include_router(integrations.router)

    return app


app = create_app()
