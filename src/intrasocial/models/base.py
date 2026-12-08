"""Base OOP entity definitions and shared domain helpers."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str = "") -> str:
    """Generate a compact collision-resistant identifier."""
    raw = uuid.uuid4().hex
    return f"{prefix}_{raw}" if prefix else raw


@dataclass
class BaseEntity:
    """Shared base class for domain entities providing identity and serialization."""

    id: str = field(default_factory=new_id)
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        """Serialize entity attributes into a plain dictionary."""
        return {"id": self.id, "created_at": self.created_at}
