"""User domain model with role-based permissions and key metadata."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from intrasocial.models.base import BaseEntity, new_id, utc_now_iso

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


class UserRole(str, Enum):
    """Supported access-control roles within the organization."""

    MEMBER = "member"
    MODERATOR = "moderator"
    ADMIN = "admin"


@dataclass
class User(BaseEntity):
    """Internal organization user with authentication and E2EE key material."""

    username: str = ""
    display_name: str = ""
    department: str = "General"
    role: UserRole = UserRole.MEMBER
    bio: str = ""
    password_hash: str = ""
    password_salt: str = ""
    x25519_public_key: str = ""
    ed25519_public_key: str = ""
    encrypted_private_bundle: str = ""
    is_active: bool = True
    id: str = field(default_factory=lambda: new_id("usr"))
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.username = self.username.strip().lower()
        if not _USERNAME_RE.match(self.username):
            raise ValueError(
                "Username must be 3-32 characters using letters, digits, '_', '.', or '-'."
            )
        self.display_name = (self.display_name or self.username).strip()
        if len(self.display_name) > 64:
            raise ValueError("Display name must not exceed 64 characters.")
        self.department = (self.department or "General").strip()
        if isinstance(self.role, str):
            self.role = UserRole(self.role.lower())
        self.bio = (self.bio or "").strip()[:280]

    def has_role(self, *roles: UserRole | str) -> bool:
        """Return True if this user holds any of the supplied roles."""
        normalized = {r.value if isinstance(r, UserRole) else str(r).lower() for r in roles}
        return self.role.value in normalized

    def can_moderate(self) -> bool:
        """Return True if the user is a moderator or administrator."""
        return self.has_role(UserRole.MODERATOR, UserRole.ADMIN)

    def public_key_fingerprint(self) -> str:
        """Compute a short SHA-256 fingerprint of the user's identity keys for verification."""
        if not self.x25519_public_key:
            return "UNAVAILABLE"
        material = f"{self.x25519_public_key}|{self.ed25519_public_key}".encode("utf-8")
        digest = hashlib.sha256(material).hexdigest().upper()
        return ":".join(digest[i : i + 4] for i in range(0, 24, 4))

    def to_public_dict(self) -> dict[str, Any]:
        """Return non-sensitive user fields safe to share across the LAN directory."""
        return {
            "id": self.id,
            "username": self.username,
            "display_name": self.display_name,
            "department": self.department,
            "role": self.role.value,
            "bio": self.bio,
            "x25519_public_key": self.x25519_public_key,
            "ed25519_public_key": self.ed25519_public_key,
            "key_fingerprint": self.public_key_fingerprint(),
            "is_active": self.is_active,
            "created_at": self.created_at,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize public user representation."""
        return self.to_public_dict()
