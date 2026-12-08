"""Generator-backed feed loading and authorization filtering."""

from __future__ import annotations

from dataclasses import dataclass
from typing import AsyncGenerator, Generator, Iterable

from intrasocial.models import Post, User
from intrasocial.storage import Database


@dataclass(frozen=True)
class FeedBatch:
    """Single lazily yielded batch of authorized posts with keyset cursor."""

    posts: list[Post]
    next_cursor: str | None
    has_more: bool


def encode_cursor(created_at: str, post_id: str) -> str:
    """Encode keyset pagination cursor."""
    return f"{created_at}|{post_id}"


def decode_cursor(cursor: str | None) -> tuple[str | None, str | None]:
    """Decode keyset pagination cursor into (created_at, post_id)."""
    if not cursor or "|" not in cursor:
        return None, None
    created_at, post_id = cursor.split("|", 1)
    return created_at or None, post_id or None


def paginate_posts_generator(
    posts: Iterable[Post], batch_size: int = 10
) -> Generator[list[Post], None, None]:
    """Synchronous generator yielding fixed-size batches from any Post iterable."""
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1.")
    bucket: list[Post] = []
    for post in posts:
        bucket.append(post)
        if len(bucket) >= batch_size:
            yield bucket
            bucket = []
    if bucket:
        yield bucket


async def stream_feed_batches(
    db: Database,
    current_user: User,
    batch_size: int = 10,
    cursor: str | None = None,
    department: str | None = None,
    tag: str | None = None,
) -> AsyncGenerator[FeedBatch, None]:
    """Lazily yield authorized feed batches from SQLite using keyset pagination.

    Avoids loading the full posts table into memory by pulling bounded slices and
    filtering visibility per user on the fly.
    """
    if batch_size < 1 or batch_size > 100:
        raise ValueError("batch_size must be between 1 and 100.")

    cursor_created_at, cursor_id = decode_cursor(cursor)

    while True:
        collected: list[Post] = []
        exhausted = False

        # Fetch bounded chunks until we fill one authorized batch or reach the end.
        while len(collected) < batch_size + 1:
            needed = (batch_size + 1) - len(collected)
            raw_slice = await db.fetch_posts_slice(
                viewer_id=current_user.id,
                limit=max(needed, batch_size),
                cursor_created_at=cursor_created_at,
                cursor_id=cursor_id,
                department=department,
                tag=tag,
            )
            if not raw_slice:
                exhausted = True
                break

            last_raw = raw_slice[-1]
            cursor_created_at = last_raw.created_at
            cursor_id = last_raw.id

            for post in raw_slice:
                if post.can_view(current_user):
                    collected.append(post)
                    if len(collected) == batch_size + 1:
                        # Reset cursor to the last item that will actually be emitted.
                        last_emitted = collected[batch_size - 1]
                        cursor_created_at = last_emitted.created_at
                        cursor_id = last_emitted.id
                        break

            if len(raw_slice) < max(needed, batch_size):
                exhausted = True
                break

        if not collected:
            break

        has_more = len(collected) > batch_size or not exhausted
        emitted = collected[:batch_size]
        next_cursor = (
            encode_cursor(emitted[-1].created_at, emitted[-1].id)
            if emitted and has_more
            else None
        )
        yield FeedBatch(posts=emitted, next_cursor=next_cursor, has_more=has_more)

        if not has_more:
            break


async def iter_feed_posts(
    db: Database,
    current_user: User,
    batch_size: int = 10,
    department: str | None = None,
    tag: str | None = None,
) -> AsyncGenerator[Post, None]:
    """Stream individual authorized Post objects lazily across batches."""
    async for batch in stream_feed_batches(
        db=db,
        current_user=current_user,
        batch_size=batch_size,
        department=department,
        tag=tag,
    ):
        for post in batch.posts:
            yield post
