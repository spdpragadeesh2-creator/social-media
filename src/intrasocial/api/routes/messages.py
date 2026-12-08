"""End-to-end encrypted direct message relay routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from intrasocial.api.deps import get_current_user, get_db
from intrasocial.api.schemas import EncryptedMessageSendRequest
from intrasocial.models import Message, User
from intrasocial.security import rate_limit, require_auth
from intrasocial.storage import Database

router = APIRouter(prefix="/api/v1/messages", tags=["E2EE Direct Messages"])


@router.get("/conversations")
@require_auth
async def list_conversations(
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> list[dict[str, Any]]:
    """Return active conversation threads with unread counts and peer public keys."""
    return await db.list_conversation_summaries(current_user.id)


@router.get("/unread-count")
@require_auth
async def get_unread_count(
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, int]:
    """Return total unread E2EE direct message count for the user."""
    count = await db.count_unread_messages(current_user.id)
    return {"unread_count": count}


@router.get("/{peer_username}")
@require_auth
async def get_conversation_messages(
    peer_username: str,
    limit: int = Query(default=100, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Fetch encrypted message envelopes between the current user and peer."""
    peer = await db.get_user_by_username(peer_username)
    if peer is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Peer user not found.")
    messages = await db.list_conversation_messages(current_user.id, peer.id, limit=limit)
    return {
        "peer": peer.to_public_dict(),
        "messages": [m.to_dict() for m in messages],
    }


@router.post("", status_code=status.HTTP_201_CREATED)
@require_auth
@rate_limit(max_calls=60, window_seconds=60)
async def send_encrypted_message(
    payload: EncryptedMessageSendRequest,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Store an end-to-end encrypted message envelope (server never sees plaintext)."""
    recipient = await db.get_user_by_username(payload.recipient_username)
    if recipient is None or not recipient.is_active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Recipient user not found."
        )
    if recipient.id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Cannot send direct messages to yourself.",
        )

    try:
        message = Message(
            sender_id=current_user.id,
            sender_username=current_user.username,
            recipient_id=recipient.id,
            recipient_username=recipient.username,
            ciphertext_b64=payload.ciphertext_b64,
            nonce_b64=payload.nonce_b64,
            salt_b64=payload.salt_b64,
            signature_b64=payload.signature_b64,
            sender_x25519_public_key=current_user.x25519_public_key,
            sender_ed25519_public_key=current_user.ed25519_public_key,
            created_at=payload.created_at,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    await db.store_message(message)
    return message.to_dict()


@router.post("/{peer_username}/read")
@require_auth
async def mark_read(
    peer_username: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> dict[str, Any]:
    """Mark all messages from peer_username as read by current_user."""
    peer = await db.get_user_by_username(peer_username)
    if peer is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Peer user not found.")
    updated = await db.mark_conversation_read(recipient_id=current_user.id, sender_id=peer.id)
    return {"marked_read": updated}
