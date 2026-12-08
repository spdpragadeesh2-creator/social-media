"""Async HTTP client for IntraSocial featuring concurrent fetching and client-side E2EE."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from intrasocial.models import utc_now_iso
from intrasocial.security import (
    DecryptionError,
    IdentityKeyPair,
    decrypt_direct_message,
    decrypt_private_bundle,
    encrypt_direct_message,
    encrypt_private_bundle,
    generate_identity_keypair,
)


class ApiClientError(Exception):
    """Raised when the REST API returns an error status."""

    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"HTTP {status_code}: {detail}")


def run_async(coro: Any) -> Any:
    """Execute an async coroutine safely from synchronous UI handlers."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    # Fallback when called inside an active event loop.
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


class AsyncIntraSocialClient:
    """Async REST client handling concurrent data fetching and local E2EE."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self._transport = transport
        self.timeout = timeout

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if extra:
            headers.update(extra)
        return headers

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(),
            timeout=self.timeout,
            transport=self._transport,
        )

    @staticmethod
    def _parse_response(resp: httpx.Response) -> Any:
        try:
            data = resp.json()
        except Exception:
            data = {"detail": resp.text or "Unexpected server response."}
        if resp.status_code >= 400:
            detail = data.get("detail", str(data)) if isinstance(data, dict) else str(data)
            raise ApiClientError(resp.status_code, str(detail))
        return data

    # ------------------------------------------------------------------
    # Authentication & E2EE Key Lifecycle
    # ------------------------------------------------------------------
    async def register(
        self,
        username: str,
        password: str,
        display_name: str,
        department: str,
        bio: str = "",
    ) -> tuple[dict[str, Any], IdentityKeyPair]:
        """Generate identity keys locally, wrap private keys, and register account."""
        keypair = generate_identity_keypair()
        encrypted_bundle = encrypt_private_bundle(keypair, password)
        payload = {
            "username": username,
            "password": password,
            "display_name": display_name,
            "department": department,
            "bio": bio,
            "x25519_public_key": keypair.x25519_public_b64,
            "ed25519_public_key": keypair.ed25519_public_b64,
            "encrypted_private_bundle": encrypted_bundle,
        }
        async with self._client() as client:
            resp = await client.post("/api/v1/auth/register", json=payload)
            data = self._parse_response(resp)
        self.token = data["access_token"]
        return data, keypair

    async def login(self, username: str, password: str) -> tuple[dict[str, Any], IdentityKeyPair]:
        """Authenticate and unlock the user's E2EE private keys locally."""
        async with self._client() as client:
            resp = await client.post(
                "/api/v1/auth/login",
                json={"username": username, "password": password},
            )
            data = self._parse_response(resp)
        keypair = decrypt_private_bundle(data["encrypted_private_bundle"], password)
        self.token = data["access_token"]
        return data, keypair

    async def logout(self) -> None:
        async with self._client() as client:
            resp = await client.post("/api/v1/auth/logout")
            self._parse_response(resp)
        self.token = None

    # ------------------------------------------------------------------
    # Concurrent Workspace Snapshot (Async I/O Fan-Out)
    # ------------------------------------------------------------------
    async def fetch_workspace_snapshot(
        self,
        department: str | None = None,
        tag: str | None = None,
        batch_size: int = 10,
    ) -> dict[str, Any]:
        """Concurrently fetch user profile, feed batch, directory, and unread count."""
        params: dict[str, Any] = {"batch_size": batch_size}
        if department and department.lower() != "all":
            params["department"] = department
        if tag:
            params["tag"] = tag

        async with self._client() as client:
            me_req = client.get("/api/v1/auth/me")
            feed_req = client.get("/api/v1/posts", params=params)
            users_req = client.get("/api/v1/users")
            unread_req = client.get("/api/v1/messages/unread-count")
            me_resp, feed_resp, users_resp, unread_resp = await asyncio.gather(
                me_req, feed_req, users_req, unread_req
            )

        return {
            "me": self._parse_response(me_resp),
            "feed": self._parse_response(feed_resp),
            "users": self._parse_response(users_resp),
            "unread_count": self._parse_response(unread_resp).get("unread_count", 0),
        }

    # ------------------------------------------------------------------
    # Feed, Posts & Comments
    # ------------------------------------------------------------------
    async def fetch_feed_batch(
        self,
        cursor: str | None = None,
        batch_size: int = 10,
        department: str | None = None,
        tag: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"batch_size": batch_size}
        if cursor:
            params["cursor"] = cursor
        if department and department.lower() != "all":
            params["department"] = department
        if tag:
            params["tag"] = tag
        async with self._client() as client:
            resp = await client.get("/api/v1/posts", params=params)
            return self._parse_response(resp)

    async def create_post(
        self,
        title: str,
        content: str,
        tags: list[str],
        visibility: str = "company",
        department: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "title": title,
            "content": content,
            "tags": tags,
            "visibility": visibility,
        }
        if department:
            payload["department"] = department
        async with self._client() as client:
            resp = await client.post("/api/v1/posts", json=payload)
            return self._parse_response(resp)

    async def toggle_like(self, post_id: str) -> dict[str, Any]:
        async with self._client() as client:
            resp = await client.post(f"/api/v1/posts/{post_id}/like")
            return self._parse_response(resp)

    async def delete_post(self, post_id: str) -> dict[str, Any]:
        async with self._client() as client:
            resp = await client.delete(f"/api/v1/posts/{post_id}")
            return self._parse_response(resp)

    async def list_comments(self, post_id: str) -> list[dict[str, Any]]:
        async with self._client() as client:
            resp = await client.get(f"/api/v1/posts/{post_id}/comments")
            return self._parse_response(resp)

    async def create_comment(self, post_id: str, content: str) -> dict[str, Any]:
        async with self._client() as client:
            resp = await client.post(
                f"/api/v1/posts/{post_id}/comments",
                json={"content": content},
            )
            return self._parse_response(resp)

    # ------------------------------------------------------------------
    # Users & Profiles
    # ------------------------------------------------------------------
    async def list_users(self, department: str | None = None) -> list[dict[str, Any]]:
        params = {"department": department} if department and department != "all" else {}
        async with self._client() as client:
            resp = await client.get("/api/v1/users", params=params)
            return self._parse_response(resp)

    async def update_my_profile(
        self, display_name: str, department: str, bio: str
    ) -> dict[str, Any]:
        async with self._client() as client:
            resp = await client.patch(
                "/api/v1/users/me",
                json={"display_name": display_name, "department": department, "bio": bio},
            )
            return self._parse_response(resp)

    async def update_user_role(self, username: str, role: str) -> dict[str, Any]:
        async with self._client() as client:
            resp = await client.patch(
                f"/api/v1/users/{username}/role",
                json={"role": role},
            )
            return self._parse_response(resp)

    # ------------------------------------------------------------------
    # End-to-End Encrypted Direct Messages
    # ------------------------------------------------------------------
    async def list_conversations(self) -> list[dict[str, Any]]:
        async with self._client() as client:
            resp = await client.get("/api/v1/messages/conversations")
            return self._parse_response(resp)

    async def send_encrypted_message(
        self,
        sender_id: str,
        sender_keys: IdentityKeyPair,
        recipient_username: str,
        plaintext: str,
    ) -> dict[str, Any]:
        """Fetch recipient public key, encrypt message locally, and send ciphertext."""
        async with self._client() as client:
            peer_resp = await client.get(f"/api/v1/users/{recipient_username}")
            peer = self._parse_response(peer_resp)
            timestamp = utc_now_iso()
            envelope = encrypt_direct_message(
                sender_keys=sender_keys,
                recipient_x25519_public_b64=peer["x25519_public_key"],
                plaintext=plaintext,
                sender_id=sender_id,
                recipient_id=peer["id"],
                timestamp=timestamp,
            )
            send_resp = await client.post(
                "/api/v1/messages",
                json={
                    "recipient_username": recipient_username,
                    "ciphertext_b64": envelope.ciphertext_b64,
                    "nonce_b64": envelope.nonce_b64,
                    "salt_b64": envelope.salt_b64,
                    "signature_b64": envelope.signature_b64,
                    "created_at": timestamp,
                },
            )
            return self._parse_response(send_resp)

    async def get_decrypted_conversation(
        self,
        own_id: str,
        own_keys: IdentityKeyPair,
        peer_username: str,
        mark_read: bool = True,
    ) -> dict[str, Any]:
        """Fetch encrypted thread, decrypt locally, and optionally mark read concurrently."""
        async with self._client() as client:
            thread_req = client.get(f"/api/v1/messages/{peer_username}")
            if mark_read:
                read_req = client.post(f"/api/v1/messages/{peer_username}/read")
                thread_resp, _ = await asyncio.gather(thread_req, read_req)
            else:
                thread_resp = await thread_req
        raw = self._parse_response(thread_resp)
        peer = raw["peer"]
        decrypted_items: list[dict[str, Any]] = []
        for msg in raw["messages"]:
            try:
                body = decrypt_direct_message(
                    own_keys=own_keys,
                    peer_x25519_public_b64=peer["x25519_public_key"],
                    sender_ed25519_public_b64=msg["sender_ed25519_public_key"],
                    ciphertext_b64=msg["ciphertext_b64"],
                    nonce_b64=msg["nonce_b64"],
                    salt_b64=msg["salt_b64"],
                    signature_b64=msg["signature_b64"],
                    sender_id=msg["sender_id"],
                    recipient_id=msg["recipient_id"],
                    timestamp=msg["created_at"],
                )
                verified = True
            except DecryptionError:
                body = "[Unable to decrypt or verify message signature]"
                verified = False
            decrypted_items.append(
                {
                    "id": msg["id"],
                    "sender_id": msg["sender_id"],
                    "sender_username": msg["sender_username"],
                    "recipient_username": msg["recipient_username"],
                    "plaintext": body,
                    "verified": verified,
                    "is_outgoing": msg["sender_id"] == own_id,
                    "created_at": msg["created_at"],
                }
            )
        return {"peer": peer, "messages": decrypted_items}

    # ------------------------------------------------------------------
    # Admin & Integrations
    # ------------------------------------------------------------------
    async def fetch_admin_overview(self) -> dict[str, Any]:
        """Concurrently fetch API keys, webhooks, and audit logs for admins."""
        async with self._client() as client:
            keys_req = client.get("/api/v1/integrations/api-keys")
            hooks_req = client.get("/api/v1/integrations/webhooks")
            logs_req = client.get("/api/v1/integrations/audit-logs")
            keys_r, hooks_r, logs_r = await asyncio.gather(keys_req, hooks_req, logs_req)
        return {
            "api_keys": self._parse_response(keys_r),
            "webhooks": self._parse_response(hooks_r),
            "audit_logs": self._parse_response(logs_r),
        }

    async def create_api_key(self, name: str) -> dict[str, Any]:
        async with self._client() as client:
            resp = await client.post("/api/v1/integrations/api-keys", json={"name": name})
            return self._parse_response(resp)

    async def revoke_api_key(self, key_id: str) -> dict[str, Any]:
        async with self._client() as client:
            resp = await client.delete(f"/api/v1/integrations/api-keys/{key_id}")
            return self._parse_response(resp)

    async def create_webhook(
        self, name: str, target_url: str, secret: str, event_type: str = "post.created"
    ) -> dict[str, Any]:
        async with self._client() as client:
            resp = await client.post(
                "/api/v1/integrations/webhooks",
                json={
                    "name": name,
                    "target_url": target_url,
                    "secret": secret,
                    "event_type": event_type,
                },
            )
            return self._parse_response(resp)

    async def delete_webhook(self, hook_id: str) -> dict[str, Any]:
        async with self._client() as client:
            resp = await client.delete(f"/api/v1/integrations/webhooks/{hook_id}")
            return self._parse_response(resp)

    async def fetch_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        async with self._client() as client:
            resp = await client.get("/api/v1/integrations/audit-logs", params={"limit": limit})
            return self._parse_response(resp)
