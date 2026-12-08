"""User directory and profile routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from intrasocial.api.deps import get_current_user, get_db
from intrasocial.api.schemas import ProfileUpdateRequest, RoleUpdateRequest
from intrasocial.models import User, UserRole
from intrasocial.security import audit_log, require_auth, require_roles
from intrasocial.storage import Database

router = APIRouter(prefix="/api/v1/users", tags=["Users"])


@router.get("")
@require_auth
async def list_users(
    department: str | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> list[dict[str, Any]]:
    """List active colleagues with their public E2EE keys and fingerprints."""
    users = await db.list_users(department=department)
    return [u.to_public_dict() for u in users]


@router.patch("/me")
@require_auth
async def update_my_profile(
    payload: ProfileUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Update the authenticated user's display name, department, or bio."""
    updated = await db.update_user_profile(
        user_id=current_user.id,
        display_name=payload.display_name,
        department=payload.department,
        bio=payload.bio,
    )
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    return updated.to_public_dict()


@router.get("/{username}")
@require_auth
async def get_user_profile(
    username: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Retrieve a colleague's public profile and E2EE public keys."""
    user = await db.get_user_by_username(username)
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    return user.to_public_dict()


@router.patch("/{username}/role")
@require_roles(UserRole.ADMIN)
@audit_log("user.role_update")
async def update_user_role(
    username: str,
    payload: RoleUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Admin-only endpoint to update a colleague's RBAC role."""
    target = await db.get_user_by_username(username)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    try:
        new_role = UserRole(payload.role.strip().lower())
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Role must be one of: member, moderator, admin.",
        ) from exc
    updated = await db.update_user_role(target.id, new_role)
    return updated.to_public_dict() if updated else target.to_public_dict()
