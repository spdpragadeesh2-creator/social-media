"""External integration, API key, webhook, and audit log routes."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from intrasocial.api.deps import get_api_key_record, get_current_user, get_db, get_dispatcher
from intrasocial.api.schemas import (
    ApiKeyCreateRequest,
    ExternalAnnouncementRequest,
    WebhookCreateRequest,
)
from intrasocial.models import Post, PostVisibility, User, UserRole
from intrasocial.security import (
    audit_log,
    generate_api_key,
    rate_limit,
    require_api_key,
    require_roles,
)
from intrasocial.services import WebhookDispatcher
from intrasocial.storage import Database

router = APIRouter(prefix="/api/v1/integrations", tags=["External Integrations"])


@router.get("/health")
async def health_check() -> dict[str, str]:
    """Public LAN health check endpoint."""
    return {"status": "ok", "service": "intrasocial"}


@router.post("/announcements", status_code=status.HTTP_201_CREATED)
@require_api_key
@rate_limit(max_calls=30, window_seconds=60)
async def post_external_announcement(
    payload: ExternalAnnouncementRequest,
    api_key_record: dict[str, Any] = Depends(get_api_key_record),
    db: Database = Depends(get_db),
    dispatcher: WebhookDispatcher = Depends(get_dispatcher),
) -> dict[str, Any]:
    """Publish an internal announcement from an external LAN service using X-API-Key."""
    creator = await db.get_user_by_id(api_key_record["created_by"])
    if creator is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key owner no longer exists.",
        )

    post = Post(
        author_id=creator.id,
        author_username=creator.username,
        author_display_name=f"{creator.display_name} [Integration: {api_key_record['name']}]",
        title=payload.title,
        content=payload.content,
        tags=payload.tags,
        visibility=PostVisibility.COMPANY,
        department=payload.department,
    )
    created = await db.create_post(post)
    await db.record_audit(
        "integration.announcement",
        api_key_record["name"],
        "success",
        f"post_id={created.id}",
    )
    asyncio.create_task(dispatcher.dispatch(db, "post.created", created.to_dict()))
    return created.to_dict()


@router.get("/api-keys")
@require_roles(UserRole.ADMIN)
async def list_api_keys(
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> list[dict[str, Any]]:
    """Admin-only list of issued integration API keys (without raw secrets)."""
    return await db.list_api_keys()


@router.post("/api-keys", status_code=status.HTTP_201_CREATED)
@require_roles(UserRole.ADMIN)
@audit_log("integration.api_key_create")
async def create_integration_api_key(
    payload: ApiKeyCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Admin-only endpoint to issue a new external integration API key."""
    raw_key, key_hash = generate_api_key()
    record = await db.create_api_key(
        name=payload.name,
        key_hash=key_hash,
        created_by=current_user.id,
    )
    return {**record, "api_key": raw_key}


@router.delete("/api-keys/{key_id}")
@require_roles(UserRole.ADMIN)
@audit_log("integration.api_key_revoke")
async def revoke_integration_api_key(
    key_id: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, str]:
    """Admin-only endpoint to revoke an integration API key."""
    revoked = await db.revoke_api_key(key_id)
    if not revoked:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")
    return {"status": "revoked", "key_id": key_id}


@router.get("/webhooks")
@require_roles(UserRole.ADMIN)
async def list_webhooks(
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> list[dict[str, Any]]:
    """Admin-only list of outbound webhooks (secrets masked)."""
    hooks = await db.list_webhooks()
    return [
        {
            "id": h["id"],
            "name": h["name"],
            "target_url": h["target_url"],
            "event_type": h["event_type"],
            "is_active": bool(h["is_active"]),
            "created_at": h["created_at"],
        }
        for h in hooks
    ]


@router.post("/webhooks", status_code=status.HTTP_201_CREATED)
@require_roles(UserRole.ADMIN)
@audit_log("integration.webhook_create")
async def create_webhook(
    payload: WebhookCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Register an outbound LAN webhook for platform events."""
    if not (
        payload.target_url.startswith("http://") or payload.target_url.startswith("https://")
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Webhook target_url must start with http:// or https://.",
        )
    return await db.create_webhook(
        name=payload.name,
        target_url=payload.target_url,
        secret=payload.secret,
        event_type=payload.event_type,
    )


@router.delete("/webhooks/{hook_id}")
@require_roles(UserRole.ADMIN)
@audit_log("integration.webhook_delete")
async def delete_webhook(
    hook_id: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, str]:
    """Delete an outbound webhook subscription."""
    deleted = await db.delete_webhook(hook_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found.")
    return {"status": "deleted", "hook_id": hook_id}


@router.get("/audit-logs")
@require_roles(UserRole.ADMIN, UserRole.MODERATOR)
async def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> list[dict[str, Any]]:
    """Retrieve recent security audit log entries."""
    return await db.list_audit_logs(limit=limit)
