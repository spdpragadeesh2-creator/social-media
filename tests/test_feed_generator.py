"""Tests for generator-based feed pagination and visibility filtering."""

from __future__ import annotations

from pathlib import Path

import pytest

from intrasocial.models import Post, PostVisibility, User, UserRole
from intrasocial.services import iter_feed_posts, paginate_posts_generator, stream_feed_batches
from intrasocial.storage import Database


def test_sync_paginate_posts_generator() -> None:
    posts = [
        Post(author_id="u1", title=f"Post {i}", content=f"Body {i}")
        for i in range(7)
    ]
    batches = list(paginate_posts_generator(posts, batch_size=3))
    assert [len(b) for b in batches] == [3, 3, 1]


@pytest.mark.asyncio
async def test_async_feed_generator_cursor_and_visibility(tmp_path: Path) -> None:
    db = Database(tmp_path / "feed_test.db")
    await db.connect()
    try:
        eng_user = User(
            id="usr_eng",
            username="eng_user",
            department="Engineering",
            role=UserRole.MEMBER,
            password_hash="h",
            password_salt="s",
            x25519_public_key="x1",
            ed25519_public_key="e1",
            encrypted_private_bundle="b1",
        )
        hr_user = User(
            id="usr_hr",
            username="hr_user",
            department="HR",
            role=UserRole.MEMBER,
            password_hash="h",
            password_salt="s",
            x25519_public_key="x2",
            ed25519_public_key="e2",
            encrypted_private_bundle="b2",
        )
        await db.create_user(eng_user)
        await db.create_user(hr_user)

        for idx in range(5):
            vis = PostVisibility.DEPARTMENT if idx % 2 == 0 else PostVisibility.COMPANY
            await db.create_post(
                Post(
                    author_id=eng_user.id,
                    title=f"Item {idx}",
                    content=f"Content {idx}",
                    visibility=vis,
                    department="Engineering",
                    created_at=f"2026-12-07T10:0{idx}:00+00:00",
                    updated_at=f"2026-12-07T10:0{idx}:00+00:00",
                )
            )

        # Engineering user sees all 5 posts streamed in batches of 2 -> 2, 2, 1.
        eng_batches = [
            batch
            async for batch in stream_feed_batches(db, eng_user, batch_size=2)
        ]
        assert [len(b.posts) for b in eng_batches] == [2, 2, 1]

        # HR user only sees the 2 COMPANY posts via iter_feed_posts generator.
        hr_posts = [p async for p in iter_feed_posts(db, hr_user, batch_size=2)]
        assert len(hr_posts) == 2
        assert all(p.visibility == PostVisibility.COMPANY for p in hr_posts)
    finally:
        await db.close()
