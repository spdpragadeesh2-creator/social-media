"""FastAPI dependency providers for database, authentication, and integrations."""

from __future__ import annotations

from typing import Any

from fastapi import Depends, Header, Request

from intrasocial.config import Settings
from intrasocial.models import User
from intrasocial.security import AuthenticationError, TokenError, hash_api_key, verify_access_token
from intrasocial.services import WebhookDispatcher
from intrasocial.storage import Database


def get_db(request: Request) -> Database:
    """Return initialized Database from FastAPI application state."""
    return request.app.state.db


def get_settings_dep(request: Request) -> Settings:
    """Return runtime Settings from FastAPI application state."""
    return request.app.state.settings


def get_dispatcher(request: Request) -> WebhookDispatcher:
    """Return async WebhookDispatcher from application state."""
    return request.app.state.webhook_dispatcher


async def get_token_claims(
    authorization: str | None = Header(default=None),
    settings: Settings = Depends(get_settings_dep),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Extract, verify, and check revocation status of the Bearer access token."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise AuthenticationError("Missing Bearer authorization token.")
    token = authorization.split(" ", 1)[1].strip()
    try:
        claims = verify_access_token(token, settings.secret_key)
    except TokenError as exc:
        raise AuthenticationError(str(exc)) from exc
    if await db.is_token_revoked(claims["jti"]):
        raise AuthenticationError("Session token has been revoked.")
    return claims


async def get_current_user(
    claims: dict[str, Any] = Depends(get_token_claims),
    db: Database = Depends(get_db),
) -> User:
    """Resolve authenticated User entity from verified token claims."""
    user = await db.get_user_by_id(claims["sub"])
    if user is None or not user.is_active:
        raise AuthenticationError("Authenticated user account not found or inactive.")
    return user


async def get_api_key_record(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Validate an external integration X-API-Key header."""
    if not x_api_key:
        raise AuthenticationError("Missing X-API-Key header.")
    record = await db.get_api_key_by_hash(hash_api_key(x_api_key.strip()))
    if record is None or not record.get("is_active", False):
        raise AuthenticationError("Invalid or revoked API key.")
    return record
