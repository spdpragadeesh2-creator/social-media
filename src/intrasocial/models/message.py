"""End-to-end encrypted direct message domain model."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from intrasocial.models.base import BaseEntity, new_id, utc_now_iso


@dataclass
class Message(BaseEntity):
    """Encrypted direct message envelope stored on the server.

    Plaintext is never persisted or transmitted to the server. Only ciphertext,
    AEAD nonce, HKDF salt, and Ed25519 sender signature are stored.
    """

    sender_id: str = ""
    sender_username: str = ""
    recipient_id: str = ""
    recipient_username: str = ""
    ciphertext_b64: str = ""
    nonce_b64: str = ""
    salt_b64: str = ""
    signature_b64: str = ""
    sender_x25519_public_key: str = ""
    sender_ed25519_public_key: str = ""
    is_read: bool = False
    id: str = field(default_factory=lambda: new_id("msg"))
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        if not self.sender_id or not self.recipient_id:
            raise ValueError("Message requires both sender_id and recipient_id.")
        if not self.ciphertext_b64 or not self.nonce_b64 or not self.salt_b64:
            raise ValueError("Encrypted message requires ciphertext, nonce, and salt.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize encrypted envelope metadata."""
        return {
            "id": self.id,
            "sender_id": self.sender_id,
            "sender_username": self.sender_username,
            "recipient_id": self.recipient_id,
            "recipient_username": self.recipient_username,
            "ciphertext_b64": self.ciphertext_b64,
            "nonce_b64": self.nonce_b64,
            "salt_b64": self.salt_b64,
            "signature_b64": self.signature_b64,
            "sender_x25519_public_key": self.sender_x25519_public_key,
            "sender_ed25519_public_key": self.sender_ed25519_public_key,
            "is_read": self.is_read,
            "created_at": self.created_at,
        }
