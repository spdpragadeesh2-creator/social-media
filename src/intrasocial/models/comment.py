"""Comment domain model for post discussions."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from intrasocial.models.base import BaseEntity, new_id, utc_now_iso
from intrasocial.models.user import User


@dataclass
class Comment(BaseEntity):
    """Comment attached to an internal post."""

    post_id: str = ""
    author_id: str = ""
    author_username: str = ""
    author_display_name: str = ""
    content: str = ""
    id: str = field(default_factory=lambda: new_id("cmt"))
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.content = self.content.strip()
        if not self.content or len(self.content) > 2000:
            raise ValueError("Comment content must be between 1 and 2000 characters.")
        if not self.post_id:
            raise ValueError("Comment must reference a valid post_id.")

    def can_delete(self, user: User) -> bool:
        """Return True if the user authored the comment or can moderate."""
        return user.id == self.author_id or user.can_moderate()

    def to_dict(self) -> dict[str, Any]:
        """Serialize comment attributes."""
        return {
            "id": self.id,
            "post_id": self.post_id,
            "author_id": self.author_id,
            "author_username": self.author_username,
            "author_display_name": self.author_display_name,
            "content": self.content,
            "created_at": self.created_at,
        }
