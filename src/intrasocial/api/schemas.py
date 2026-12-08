"""Pydantic request and response schemas for the IntraSocial REST API."""

from __future__ import annotations

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=8, max_length=128)
    display_name: str = Field(default="", max_length=64)
    department: str = Field(default="General", max_length=48)
    bio: str = Field(default="", max_length=280)
    x25519_public_key: str = Field(..., min_length=16)
    ed25519_public_key: str = Field(..., min_length=16)
    encrypted_private_bundle: str = Field(..., min_length=16)


class LoginRequest(BaseModel):
    username: str
    password: str


class ProfileUpdateRequest(BaseModel):
    display_name: str | None = Field(default=None, max_length=64)
    department: str | None = Field(default=None, max_length=48)
    bio: str | None = Field(default=None, max_length=280)


class RoleUpdateRequest(BaseModel):
    role: str


class PostCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=140)
    content: str = Field(..., min_length=1, max_length=5000)
    tags: list[str] = Field(default_factory=list)
    visibility: str = Field(default="company")
    department: str | None = Field(default=None, max_length=48)


class PostUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=140)
    content: str | None = Field(default=None, min_length=1, max_length=5000)


class CommentCreateRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=2000)


class EncryptedMessageSendRequest(BaseModel):
    recipient_username: str
    ciphertext_b64: str
    nonce_b64: str
    salt_b64: str
    signature_b64: str
    created_at: str


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=64)


class WebhookCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=64)
    target_url: str = Field(..., min_length=8, max_length=512)
    secret: str = Field(..., min_length=8, max_length=128)
    event_type: str = Field(default="post.created", max_length=64)


class ExternalAnnouncementRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=140)
    content: str = Field(..., min_length=1, max_length=5000)
    tags: list[str] = Field(default_factory=lambda: ["announcement"])
    department: str = Field(default="General", max_length=48)
