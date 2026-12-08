"""Post domain model with visibility controls and tagging."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from intrasocial.models.base import BaseEntity, new_id, utc_now_iso
from intrasocial.models.user import User, UserRole


class PostVisibility(str, Enum):
    """Visibility scope for internal posts."""

    COMPANY = "company"
    DEPARTMENT = "department"


@dataclass
class Post(BaseEntity):
    """Internal social feed post."""

    author_id: str = ""
    author_username: str = ""
    author_display_name: str = ""
    title: str = ""
    content: str = ""
    tags: list[str] = field(default_factory=list)
    visibility: PostVisibility = PostVisibility.COMPANY
    department: str = "General"
    likes_count: int = 0
    comments_count: int = 0
    liked_by_me: bool = False
    updated_at: str = field(default_factory=utc_now_iso)
    id: str = field(default_factory=lambda: new_id("pst"))
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.title = self.title.strip()
        self.content = self.content.strip()
        if not self.title or len(self.title) > 140:
            raise ValueError("Post title must be between 1 and 140 characters.")
        if not self.content or len(self.content) > 5000:
            raise ValueError("Post content must be between 1 and 5000 characters.")
        if isinstance(self.visibility, str):
            self.visibility = PostVisibility(self.visibility.lower())
        self.department = (self.department or "General").strip()
        cleaned_tags: list[str] = []
        for raw_tag in self.tags:
            tag = raw_tag.strip().lower().lstrip("#")
            if tag and tag not in cleaned_tags and len(tag) <= 32:
                cleaned_tags.append(tag)
        self.tags = cleaned_tags[:8]

    def can_view(self, user: User) -> bool:
        """Return True when the given user is authorized to view this post."""
        if self.visibility == PostVisibility.COMPANY:
            return True
        if user.has_role(UserRole.ADMIN, UserRole.MODERATOR):
            return True
        return user.department.lower() == self.department.lower() or user.id == self.author_id

    def can_modify(self, user: User) -> bool:
        """Return True if the user is the author or has moderator/admin privileges."""
        return user.id == self.author_id or user.can_moderate()

    def edit_content(self, title: str | None = None, content: str | None = None) -> None:
        """Update post title or body with validation."""
        if title is not None:
            stripped_title = title.strip()
            if not stripped_title or len(stripped_title) > 140:
                raise ValueError("Post title must be between 1 and 140 characters.")
            self.title = stripped_title
        if content is not None:
            stripped_content = content.strip()
            if not stripped_content or len(stripped_content) > 5000:
                raise ValueError("Post content must be between 1 and 5000 characters.")
            self.content = stripped_content
        self.updated_at = utc_now_iso()

    def to_dict(self) -> dict[str, Any]:
        """Serialize post data for API and UI consumption."""
        return {
            "id": self.id,
            "author_id": self.author_id,
            "author_username": self.author_username,
            "author_display_name": self.author_display_name,
            "title": self.title,
            "content": self.content,
            "tags": list(self.tags),
            "visibility": self.visibility.value,
            "department": self.department,
            "likes_count": self.likes_count,
            "comments_count": self.comments_count,
            "liked_by_me": self.liked_by_me,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
