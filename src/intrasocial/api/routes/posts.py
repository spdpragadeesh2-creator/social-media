"""Posts, generator-backed feed pagination, likes, and comments routes."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from intrasocial.api.deps import get_current_user, get_db, get_dispatcher
from intrasocial.api.schemas import CommentCreateRequest, PostCreateRequest, PostUpdateRequest
from intrasocial.models import Comment, Post, PostVisibility, User
from intrasocial.security import AuthorizationError, audit_log, rate_limit, require_auth
from intrasocial.services import WebhookDispatcher, stream_feed_batches
from intrasocial.storage import Database

router = APIRouter(prefix="/api/v1/posts", tags=["Posts & Feed"])


@router.get("")
@require_auth
async def get_feed(
    cursor: str | None = Query(default=None),
    batch_size: int = Query(default=10, ge=1, le=50),
    department: str | None = Query(default=None),
    tag: str | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Fetch one generator-yielded batch of authorized feed posts."""
    generator = stream_feed_batches(
        db=db,
        current_user=current_user,
        batch_size=batch_size,
        cursor=cursor,
        department=department,
        tag=tag,
    )
    batch = await anext(generator, None)
    await generator.aclose()
    if batch is None:
        return {"items": [], "next_cursor": None, "has_more": False}
    return {
        "items": [p.to_dict() for p in batch.posts],
        "next_cursor": batch.next_cursor,
        "has_more": batch.has_more,
    }


@router.post("", status_code=status.HTTP_201_CREATED)
@require_auth
@rate_limit(max_calls=20, window_seconds=60)
async def create_post(
    payload: PostCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
    dispatcher: WebhookDispatcher = Depends(get_dispatcher),
) -> dict[str, Any]:
    """Create a new internal post and trigger outbound webhooks asynchronously."""
    try:
        visibility = PostVisibility(payload.visibility.strip().lower())
        post = Post(
            author_id=current_user.id,
            author_username=current_user.username,
            author_display_name=current_user.display_name,
            title=payload.title,
            content=payload.content,
            tags=payload.tags,
            visibility=visibility,
            department=(payload.department or current_user.department),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    created = await db.create_post(post)
    if created.visibility == PostVisibility.COMPANY:
        asyncio.create_task(dispatcher.dispatch(db, "post.created", created.to_dict()))
    return created.to_dict()


@router.get("/{post_id}")
@require_auth
async def get_post(
    post_id: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Retrieve a single post if the user is authorized to view it."""
    post = await db.get_post_by_id(post_id, viewer_id=current_user.id)
    if post is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    if not post.can_view(current_user):
        raise AuthorizationError("You do not have access to this department post.")
    return post.to_dict()


@router.patch("/{post_id}")
@require_auth
async def update_post(
    post_id: str,
    payload: PostUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Edit post title or content (author, moderator, or admin only)."""
    post = await db.get_post_by_id(post_id, viewer_id=current_user.id)
    if post is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    if not post.can_modify(current_user):
        raise AuthorizationError("Only the author or a moderator can edit this post.")
    try:
        post.edit_content(title=payload.title, content=payload.content)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    updated = await db.update_post(post)
    return updated.to_dict() if updated else post.to_dict()


@router.delete("/{post_id}")
@require_auth
@audit_log("post.delete")
async def delete_post(
    post_id: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, str]:
    """Delete a post (author, moderator, or admin only)."""
    post = await db.get_post_by_id(post_id, viewer_id=current_user.id)
    if post is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    if not post.can_modify(current_user):
        raise AuthorizationError("Only the author or a moderator can delete this post.")
    await db.delete_post(post_id)
    return {"status": "deleted", "post_id": post_id}


@router.post("/{post_id}/like")
@require_auth
async def toggle_like(
    post_id: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Toggle like status for the authenticated user on a visible post."""
    post = await db.get_post_by_id(post_id, viewer_id=current_user.id)
    if post is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    if not post.can_view(current_user):
        raise AuthorizationError("You do not have access to this post.")
    liked, likes_count = await db.toggle_post_like(post_id, current_user.id)
    return {"post_id": post_id, "liked_by_me": liked, "likes_count": likes_count}


@router.get("/{post_id}/comments")
@require_auth
async def list_comments(
    post_id: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> list[dict[str, Any]]:
    """List comments for a visible post."""
    post = await db.get_post_by_id(post_id, viewer_id=current_user.id)
    if post is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    if not post.can_view(current_user):
        raise AuthorizationError("You do not have access to this post.")
    comments = await db.list_comments(post_id)
    return [c.to_dict() for c in comments]


@router.post("/{post_id}/comments", status_code=status.HTTP_201_CREATED)
@require_auth
@rate_limit(max_calls=30, window_seconds=60)
async def create_comment(
    post_id: str,
    payload: CommentCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Add a comment to a visible post."""
    post = await db.get_post_by_id(post_id, viewer_id=current_user.id)
    if post is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    if not post.can_view(current_user):
        raise AuthorizationError("You do not have access to this post.")
    try:
        comment = Comment(
            post_id=post_id,
            author_id=current_user.id,
            author_username=current_user.username,
            author_display_name=current_user.display_name,
            content=payload.content,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    await db.create_comment(comment)
    return comment.to_dict()


@router.delete("/comments/{comment_id}")
@require_auth
async def delete_comment(
    comment_id: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, str]:
    """Delete a comment (author or moderator/admin only)."""
    comment = await db.get_comment_by_id(comment_id)
    if comment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Comment not found.")
    if not comment.can_delete(current_user):
        raise AuthorizationError("Only the comment author or a moderator can delete it.")
    await db.delete_comment(comment_id)
    return {"status": "deleted", "comment_id": comment_id}
