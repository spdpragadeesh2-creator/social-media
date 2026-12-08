"""Async SQLite persistence layer using aiosqlite."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import aiosqlite

from intrasocial.models import Comment, Message, Post, PostVisibility, User, UserRole, new_id, utc_now_iso

_SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    department TEXT NOT NULL,
    role TEXT NOT NULL,
    bio TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    x25519_public_key TEXT NOT NULL,
    ed25519_public_key TEXT NOT NULL,
    encrypted_private_bundle TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS posts (
    id TEXT PRIMARY KEY,
    author_id TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    visibility TEXT NOT NULL DEFAULT 'company',
    department TEXT NOT NULL DEFAULT 'General',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_posts_created_id ON posts(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_posts_department ON posts(department);

CREATE TABLE IF NOT EXISTS post_likes (
    post_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (post_id, user_id),
    FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS comments (
    id TEXT PRIMARY KEY,
    post_id TEXT NOT NULL,
    author_id TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
    FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id, created_at ASC);

CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    sender_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    salt_b64 TEXT NOT NULL,
    signature_b64 TEXT NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender_id, recipient_id, created_at ASC);

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    created_by TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS webhooks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target_url TEXT NOT NULL,
    secret TEXT NOT NULL,
    event_type TEXT NOT NULL DEFAULT 'post.created',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
"""


class Database:
    """Async SQLite repository encapsulating all IntraSocial queries."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self._conn: aiosqlite.Connection | None = None

    async def connect(self) -> None:
        """Open connection and ensure schema exists."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(str(self.db_path))
        self._conn.row_factory = aiosqlite.Row
        await self._conn.executescript(_SCHEMA_SQL)
        await self._conn.commit()

    async def close(self) -> None:
        """Close the underlying SQLite connection."""
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database connection has not been initialized.")
        return self._conn

    # ------------------------------------------------------------------
    # Users & Auth Tokens
    # ------------------------------------------------------------------
    def _row_to_user(self, row: aiosqlite.Row) -> User:
        return User(
            id=row["id"],
            username=row["username"],
            display_name=row["display_name"],
            department=row["department"],
            role=UserRole(row["role"]),
            bio=row["bio"],
            password_hash=row["password_hash"],
            password_salt=row["password_salt"],
            x25519_public_key=row["x25519_public_key"],
            ed25519_public_key=row["ed25519_public_key"],
            encrypted_private_bundle=row["encrypted_private_bundle"],
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
        )

    async def count_users(self) -> int:
        async with self.conn.execute("SELECT COUNT(*) AS cnt FROM users") as cur:
            row = await cur.fetchone()
            return int(row["cnt"]) if row else 0

    async def create_user(self, user: User) -> User:
        await self.conn.execute(
            """
            INSERT INTO users (
                id, username, display_name, department, role, bio,
                password_hash, password_salt, x25519_public_key,
                ed25519_public_key, encrypted_private_bundle, is_active, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user.id,
                user.username,
                user.display_name,
                user.department,
                user.role.value,
                user.bio,
                user.password_hash,
                user.password_salt,
                user.x25519_public_key,
                user.ed25519_public_key,
                user.encrypted_private_bundle,
                int(user.is_active),
                user.created_at,
            ),
        )
        await self.conn.commit()
        return user

    async def get_user_by_id(self, user_id: str) -> User | None:
        async with self.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)) as cur:
            row = await cur.fetchone()
            return self._row_to_user(row) if row else None

    async def get_user_by_username(self, username: str) -> User | None:
        normalized = username.strip().lower()
        async with self.conn.execute(
            "SELECT * FROM users WHERE username = ?", (normalized,)
        ) as cur:
            row = await cur.fetchone()
            return self._row_to_user(row) if row else None

    async def list_users(self, department: str | None = None) -> list[User]:
        if department and department.lower() != "all":
            query = "SELECT * FROM users WHERE is_active = 1 AND lower(department) = lower(?) ORDER BY display_name ASC"
            params: tuple[Any, ...] = (department.strip(),)
        else:
            query = "SELECT * FROM users WHERE is_active = 1 ORDER BY display_name ASC"
            params = ()
        async with self.conn.execute(query, params) as cur:
            rows = await cur.fetchall()
            return [self._row_to_user(r) for r in rows]

    async def update_user_profile(
        self,
        user_id: str,
        display_name: str | None = None,
        department: str | None = None,
        bio: str | None = None,
    ) -> User | None:
        existing = await self.get_user_by_id(user_id)
        if not existing:
            return None
        new_display = display_name.strip() if display_name is not None else existing.display_name
        new_dept = department.strip() if department is not None else existing.department
        new_bio = bio.strip()[:280] if bio is not None else existing.bio
        await self.conn.execute(
            "UPDATE users SET display_name = ?, department = ?, bio = ? WHERE id = ?",
            (new_display, new_dept, new_bio, user_id),
        )
        await self.conn.commit()
        return await self.get_user_by_id(user_id)

    async def update_user_role(self, user_id: str, role: UserRole) -> User | None:
        await self.conn.execute(
            "UPDATE users SET role = ? WHERE id = ?",
            (role.value, user_id),
        )
        await self.conn.commit()
        return await self.get_user_by_id(user_id)

    async def revoke_token(self, jti: str, expires_at: int) -> None:
        await self.conn.execute(
            "INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)",
            (jti, expires_at),
        )
        # Periodically purge already-expired revocations.
        await self.conn.execute("DELETE FROM revoked_tokens WHERE expires_at < ?", (int(time.time()),))
        await self.conn.commit()

    async def is_token_revoked(self, jti: str) -> bool:
        async with self.conn.execute(
            "SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)
        ) as cur:
            row = await cur.fetchone()
            return row is not None

    # ------------------------------------------------------------------
    # Posts & Comments
    # ------------------------------------------------------------------
    def _row_to_post(self, row: aiosqlite.Row) -> Post:
        return Post(
            id=row["id"],
            author_id=row["author_id"],
            author_username=row["author_username"],
            author_display_name=row["author_display_name"],
            title=row["title"],
            content=row["content"],
            tags=json.loads(row["tags_json"] or "[]"),
            visibility=PostVisibility(row["visibility"]),
            department=row["department"],
            likes_count=int(row["likes_count"]),
            comments_count=int(row["comments_count"]),
            liked_by_me=bool(row["liked_by_me"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    async def create_post(self, post: Post) -> Post:
        await self.conn.execute(
            """
            INSERT INTO posts (
                id, author_id, title, content, tags_json, visibility,
                department, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                post.id,
                post.author_id,
                post.title,
                post.content,
                json.dumps(post.tags),
                post.visibility.value,
                post.department,
                post.created_at,
                post.updated_at,
            ),
        )
        await self.conn.commit()
        created = await self.get_post_by_id(post.id, viewer_id=post.author_id)
        return created or post

    async def get_post_by_id(self, post_id: str, viewer_id: str) -> Post | None:
        query = """
        SELECT
            p.*,
            u.username AS author_username,
            u.display_name AS author_display_name,
            (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.id) AS likes_count,
            (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comments_count,
            EXISTS(
                SELECT 1 FROM post_likes pl2 WHERE pl2.post_id = p.id AND pl2.user_id = ?
            ) AS liked_by_me
        FROM posts p
        JOIN users u ON u.id = p.author_id
        WHERE p.id = ?
        """
        async with self.conn.execute(query, (viewer_id, post_id)) as cur:
            row = await cur.fetchone()
            return self._row_to_post(row) if row else None

    async def fetch_posts_slice(
        self,
        viewer_id: str,
        limit: int = 10,
        cursor_created_at: str | None = None,
        cursor_id: str | None = None,
        department: str | None = None,
        tag: str | None = None,
    ) -> list[Post]:
        """Fetch an ordered keyset slice of posts for generator-backed feed loading."""
        clauses: list[str] = []
        params: list[Any] = [viewer_id]

        if cursor_created_at and cursor_id:
            clauses.append("(p.created_at < ? OR (p.created_at = ? AND p.id < ?))")
            params.extend([cursor_created_at, cursor_created_at, cursor_id])
        if department and department.lower() != "all":
            clauses.append("lower(p.department) = lower(?)")
            params.append(department.strip())
        if tag:
            normalized_tag = tag.strip().lower().lstrip("#")
            clauses.append("lower(p.tags_json) LIKE ?")
            params.append(f'%"{normalized_tag}"%')

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"""
        SELECT
            p.*,
            u.username AS author_username,
            u.display_name AS author_display_name,
            (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.id) AS likes_count,
            (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comments_count,
            EXISTS(
                SELECT 1 FROM post_likes pl2 WHERE pl2.post_id = p.id AND pl2.user_id = ?
            ) AS liked_by_me
        FROM posts p
        JOIN users u ON u.id = p.author_id
        {where_sql}
        ORDER BY p.created_at DESC, p.id DESC
        LIMIT ?
        """
        params.append(limit)
        async with self.conn.execute(query, tuple(params)) as cur:
            rows = await cur.fetchall()
            return [self._row_to_post(r) for r in rows]

    async def update_post(self, post: Post) -> Post | None:
        await self.conn.execute(
            "UPDATE posts SET title = ?, content = ?, updated_at = ? WHERE id = ?",
            (post.title, post.content, post.updated_at, post.id),
        )
        await self.conn.commit()
        return await self.get_post_by_id(post.id, viewer_id=post.author_id)

    async def delete_post(self, post_id: str) -> bool:
        cur = await self.conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
        await self.conn.commit()
        return cur.rowcount > 0

    async def toggle_post_like(self, post_id: str, user_id: str) -> tuple[bool, int]:
        async with self.conn.execute(
            "SELECT 1 FROM post_likes WHERE post_id = ? AND user_id = ?", (post_id, user_id)
        ) as cur:
            exists = await cur.fetchone() is not None
        if exists:
            await self.conn.execute(
                "DELETE FROM post_likes WHERE post_id = ? AND user_id = ?", (post_id, user_id)
            )
            liked = False
        else:
            await self.conn.execute(
                "INSERT INTO post_likes (post_id, user_id, created_at) VALUES (?, ?, ?)",
                (post_id, user_id, utc_now_iso()),
            )
            liked = True
        await self.conn.commit()
        async with self.conn.execute(
            "SELECT COUNT(*) AS cnt FROM post_likes WHERE post_id = ?", (post_id,)
        ) as cur:
            row = await cur.fetchone()
            return liked, int(row["cnt"]) if row else 0

    async def create_comment(self, comment: Comment) -> Comment:
        await self.conn.execute(
            """
            INSERT INTO comments (id, post_id, author_id, content, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (comment.id, comment.post_id, comment.author_id, comment.content, comment.created_at),
        )
        await self.conn.commit()
        return comment

    async def list_comments(self, post_id: str) -> list[Comment]:
        query = """
        SELECT c.*, u.username AS author_username, u.display_name AS author_display_name
        FROM comments c
        JOIN users u ON u.id = c.author_id
        WHERE c.post_id = ?
        ORDER BY c.created_at ASC
        """
        async with self.conn.execute(query, (post_id,)) as cur:
            rows = await cur.fetchall()
            return [
                Comment(
                    id=r["id"],
                    post_id=r["post_id"],
                    author_id=r["author_id"],
                    author_username=r["author_username"],
                    author_display_name=r["author_display_name"],
                    content=r["content"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    async def get_comment_by_id(self, comment_id: str) -> Comment | None:
        query = """
        SELECT c.*, u.username AS author_username, u.display_name AS author_display_name
        FROM comments c
        JOIN users u ON u.id = c.author_id
        WHERE c.id = ?
        """
        async with self.conn.execute(query, (comment_id,)) as cur:
            r = await cur.fetchone()
            if not r:
                return None
            return Comment(
                id=r["id"],
                post_id=r["post_id"],
                author_id=r["author_id"],
                author_username=r["author_username"],
                author_display_name=r["author_display_name"],
                content=r["content"],
                created_at=r["created_at"],
            )

    async def delete_comment(self, comment_id: str) -> bool:
        cur = await self.conn.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
        await self.conn.commit()
        return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Encrypted Direct Messages
    # ------------------------------------------------------------------
    async def store_message(self, message: Message) -> Message:
        await self.conn.execute(
            """
            INSERT INTO messages (
                id, sender_id, recipient_id, ciphertext_b64, nonce_b64,
                salt_b64, signature_b64, is_read, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                message.id,
                message.sender_id,
                message.recipient_id,
                message.ciphertext_b64,
                message.nonce_b64,
                message.salt_b64,
                message.signature_b64,
                int(message.is_read),
                message.created_at,
            ),
        )
        await self.conn.commit()
        return message

    async def list_conversation_messages(
        self, user_a_id: str, user_b_id: str, limit: int = 100
    ) -> list[Message]:
        query = """
        SELECT
            m.*,
            su.username AS sender_username,
            su.x25519_public_key AS sender_x25519_public_key,
            su.ed25519_public_key AS sender_ed25519_public_key,
            ru.username AS recipient_username
        FROM messages m
        JOIN users su ON su.id = m.sender_id
        JOIN users ru ON ru.id = m.recipient_id
        WHERE (m.sender_id = ? AND m.recipient_id = ?)
           OR (m.sender_id = ? AND m.recipient_id = ?)
        ORDER BY m.created_at ASC
        LIMIT ?
        """
        async with self.conn.execute(
            query, (user_a_id, user_b_id, user_b_id, user_a_id, limit)
        ) as cur:
            rows = await cur.fetchall()
            return [
                Message(
                    id=r["id"],
                    sender_id=r["sender_id"],
                    sender_username=r["sender_username"],
                    recipient_id=r["recipient_id"],
                    recipient_username=r["recipient_username"],
                    ciphertext_b64=r["ciphertext_b64"],
                    nonce_b64=r["nonce_b64"],
                    salt_b64=r["salt_b64"],
                    signature_b64=r["signature_b64"],
                    sender_x25519_public_key=r["sender_x25519_public_key"],
                    sender_ed25519_public_key=r["sender_ed25519_public_key"],
                    is_read=bool(r["is_read"]),
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    async def mark_conversation_read(self, recipient_id: str, sender_id: str) -> int:
        cur = await self.conn.execute(
            """
            UPDATE messages SET is_read = 1
            WHERE recipient_id = ? AND sender_id = ? AND is_read = 0
            """,
            (recipient_id, sender_id),
        )
        await self.conn.commit()
        return cur.rowcount

    async def list_conversation_summaries(self, user_id: str) -> list[dict[str, Any]]:
        query = """
        SELECT
            u.id AS peer_id,
            u.username AS peer_username,
            u.display_name AS peer_display_name,
            u.department AS peer_department,
            u.x25519_public_key AS peer_x25519_public_key,
            u.ed25519_public_key AS peer_ed25519_public_key,
            MAX(m.created_at) AS last_message_at,
            SUM(CASE WHEN m.recipient_id = ? AND m.is_read = 0 THEN 1 ELSE 0 END) AS unread_count
        FROM messages m
        JOIN users u ON u.id = CASE
            WHEN m.sender_id = ? THEN m.recipient_id
            ELSE m.sender_id
        END
        WHERE m.sender_id = ? OR m.recipient_id = ?
        GROUP BY u.id
        ORDER BY last_message_at DESC
        """
        async with self.conn.execute(
            query, (user_id, user_id, user_id, user_id)
        ) as cur:
            rows = await cur.fetchall()
            return [dict(r) for r in rows]

    async def count_unread_messages(self, user_id: str) -> int:
        async with self.conn.execute(
            "SELECT COUNT(*) AS cnt FROM messages WHERE recipient_id = ? AND is_read = 0",
            (user_id,),
        ) as cur:
            row = await cur.fetchone()
            return int(row["cnt"]) if row else 0

    # ------------------------------------------------------------------
    # Integrations (API Keys, Webhooks) & Audit Logs
    # ------------------------------------------------------------------
    async def create_api_key(self, name: str, key_hash: str, created_by: str) -> dict[str, Any]:
        key_id = new_id("key")
        created_at = utc_now_iso()
        await self.conn.execute(
            """
            INSERT INTO api_keys (id, name, key_hash, created_by, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
            """,
            (key_id, name.strip(), key_hash, created_by, created_at),
        )
        await self.conn.commit()
        return {
            "id": key_id,
            "name": name.strip(),
            "created_by": created_by,
            "is_active": True,
            "created_at": created_at,
        }

    async def get_api_key_by_hash(self, key_hash: str) -> dict[str, Any] | None:
        async with self.conn.execute(
            "SELECT * FROM api_keys WHERE key_hash = ? AND is_active = 1", (key_hash,)
        ) as cur:
            row = await cur.fetchone()
            return dict(row) if row else None

    async def list_api_keys(self) -> list[dict[str, Any]]:
        async with self.conn.execute(
            "SELECT id, name, created_by, is_active, created_at FROM api_keys ORDER BY created_at DESC"
        ) as cur:
            rows = await cur.fetchall()
            return [dict(r) for r in rows]

    async def revoke_api_key(self, key_id: str) -> bool:
        cur = await self.conn.execute(
            "UPDATE api_keys SET is_active = 0 WHERE id = ?", (key_id,)
        )
        await self.conn.commit()
        return cur.rowcount > 0

    async def create_webhook(
        self, name: str, target_url: str, secret: str, event_type: str = "post.created"
    ) -> dict[str, Any]:
        hook_id = new_id("whk")
        created_at = utc_now_iso()
        await self.conn.execute(
            """
            INSERT INTO webhooks (id, name, target_url, secret, event_type, is_active, created_at)
            VALUES (?, ?, ?, ?, ?, 1, ?)
            """,
            (hook_id, name.strip(), target_url.strip(), secret, event_type.strip(), created_at),
        )
        await self.conn.commit()
        return {
            "id": hook_id,
            "name": name.strip(),
            "target_url": target_url.strip(),
            "event_type": event_type.strip(),
            "is_active": True,
            "created_at": created_at,
        }

    async def list_webhooks(self, event_type: str | None = None) -> list[dict[str, Any]]:
        if event_type:
            query = "SELECT * FROM webhooks WHERE is_active = 1 AND event_type = ? ORDER BY created_at DESC"
            params: tuple[Any, ...] = (event_type,)
        else:
            query = "SELECT * FROM webhooks ORDER BY created_at DESC"
            params = ()
        async with self.conn.execute(query, params) as cur:
            rows = await cur.fetchall()
            return [dict(r) for r in rows]

    async def delete_webhook(self, hook_id: str) -> bool:
        cur = await self.conn.execute("DELETE FROM webhooks WHERE id = ?", (hook_id,))
        await self.conn.commit()
        return cur.rowcount > 0

    async def record_audit(
        self, action: str, actor: str, status: str, detail: str = ""
    ) -> None:
        await self.conn.execute(
            """
            INSERT INTO audit_logs (id, action, actor, status, detail, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (new_id("aud"), action, actor, status, detail[:500], utc_now_iso()),
        )
        await self.conn.commit()

    async def list_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        async with self.conn.execute(
            "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?", (limit,)
        ) as cur:
            rows = await cur.fetchall()
            return [dict(r) for r in rows]
