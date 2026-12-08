"""Async outbound webhook dispatcher for external LAN integrations."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
from typing import Any

import httpx

from intrasocial.models import utc_now_iso
from intrasocial.storage import Database

logger = logging.getLogger("intrasocial.webhooks")


def sign_webhook_payload(secret: str, payload_bytes: bytes) -> str:
    """Compute HMAC-SHA256 signature header value for webhook verification."""
    digest = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


class WebhookDispatcher:
    """Concurrently dispatches signed webhook events using asyncio and httpx."""

    def __init__(self, timeout_seconds: float = 3.0) -> None:
        self.timeout_seconds = timeout_seconds

    async def _post_single(
        self,
        client: httpx.AsyncClient,
        hook: dict[str, Any],
        event_type: str,
        payload_bytes: bytes,
    ) -> dict[str, Any]:
        signature = sign_webhook_payload(hook["secret"], payload_bytes)
        headers = {
            "Content-Type": "application/json",
            "X-IntraSocial-Event": event_type,
            "X-IntraSocial-Signature": signature,
        }
        try:
            resp = await client.post(hook["target_url"], content=payload_bytes, headers=headers)
            return {
                "webhook_id": hook["id"],
                "target_url": hook["target_url"],
                "status_code": resp.status_code,
                "ok": 200 <= resp.status_code < 300,
            }
        except Exception as exc:
            logger.warning("Webhook delivery failed for %s: %s", hook["target_url"], exc)
            return {
                "webhook_id": hook["id"],
                "target_url": hook["target_url"],
                "status_code": None,
                "ok": False,
                "error": str(exc),
            }

    async def dispatch(
        self, db: Database, event_type: str, data: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Send an event payload concurrently to all matching active webhooks."""
        hooks = await db.list_webhooks(event_type=event_type)
        if not hooks:
            return []

        envelope = {
            "event": event_type,
            "timestamp": utc_now_iso(),
            "data": data,
        }
        payload_bytes = json.dumps(envelope, separators=(",", ":")).encode("utf-8")

        async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
            tasks = [
                self._post_single(client, hook, event_type, payload_bytes) for hook in hooks
            ]
            results = await asyncio.gather(*tasks, return_exceptions=False)
        return list(results)
