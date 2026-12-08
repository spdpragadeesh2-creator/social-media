"""End-to-end integration test for REST API, Async client, E2EE DM, and integrations."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import httpx
import pytest

from intrasocial.api import create_app
from intrasocial.client import ApiClientError, AsyncIntraSocialClient
from intrasocial.config import Settings
from intrasocial.storage import Database


@pytest.mark.asyncio
async def test_full_end_to_end_platform_flow(tmp_path: Path) -> None:
    db_path = tmp_path / "e2e.db"
    settings = Settings(
        app_name="IntraSocialTest",
        data_dir=tmp_path,
        db_path=db_path,
        secret_key="test-hmac-secret-key",
        api_host="127.0.0.1",
        api_port=8000,
        ui_host="127.0.0.1",
        ui_port=8501,
        api_base_url="http://testserver",
        token_ttl_seconds=3600,
        default_feed_batch_size=10,
    )
    app = create_app(settings)

    # Manually initialize lifespan state for ASGITransport testing.
    db = Database(db_path)
    await db.connect()
    app.state.db = db
    app.state.settings = settings
    from intrasocial.services import WebhookDispatcher

    app.state.webhook_dispatcher = WebhookDispatcher()

    try:
        transport = httpx.ASGITransport(app=app)
        alice_client = AsyncIntraSocialClient("http://testserver", transport=transport)
        bob_client = AsyncIntraSocialClient("http://testserver", transport=transport)

        # 1. Register Alice (first user -> admin) and Bob (member).
        alice_reg, alice_keys = await alice_client.register(
            "alice.chen", "AlicePass123!", "Alice Chen", "Engineering"
        )
        assert alice_reg["user"]["role"] == "admin"

        bob_reg, bob_keys = await bob_client.register(
            "bob.patel", "BobPass123!", "Bob Patel", "Operations"
        )
        assert bob_reg["user"]["role"] == "member"

        # 2. Alice creates a company post and an engineering-only post.
        company_post = await alice_client.create_post(
            title="Network Maintenance",
            content="Scheduled switch upgrade at 22:00.",
            tags=["ops", "network"],
            visibility="company",
        )
        await alice_client.create_post(
            title="Eng Only Secret Note",
            content="Engineering internal roadmap.",
            tags=["roadmap"],
            visibility="department",
            department="Engineering",
        )

        # 3. Bob uses concurrent snapshot fetch (asyncio.gather) and sees only company post.
        bob_snapshot = await bob_client.fetch_workspace_snapshot()
        assert len(bob_snapshot["feed"]["items"]) == 1
        assert bob_snapshot["feed"]["items"][0]["id"] == company_post["id"]

        # 4. Bob likes and comments on the company post.
        like_res = await bob_client.toggle_like(company_post["id"])
        assert like_res["liked_by_me"] is True
        assert like_res["likes_count"] == 1
        await bob_client.create_comment(company_post["id"], "Acknowledged by Operations.")
        comments = await alice_client.list_comments(company_post["id"])
        assert len(comments) == 1

        # 5. Alice sends an E2EE direct message to Bob.
        secret_text = "Rotate firewall token on rack B4."
        await alice_client.send_encrypted_message(
            sender_id=alice_reg["user"]["id"],
            sender_keys=alice_keys,
            recipient_username="bob.patel",
            plaintext=secret_text,
        )

        # Verify server SQLite database does NOT contain plaintext.
        raw_conn = sqlite3.connect(db_path)
        stored_rows = raw_conn.execute("SELECT ciphertext_b64 FROM messages").fetchall()
        raw_conn.close()
        assert len(stored_rows) == 1
        assert secret_text not in stored_rows[0][0]

        # Bob decrypts and verifies signature locally.
        thread = await bob_client.get_decrypted_conversation(
            own_id=bob_reg["user"]["id"],
            own_keys=bob_keys,
            peer_username="alice.chen",
        )
        assert len(thread["messages"]) == 1
        assert thread["messages"][0]["plaintext"] == secret_text
        assert thread["messages"][0]["verified"] is True

        # 6. Admin creates an integration API key and external service posts announcement.
        key_res = await alice_client.create_api_key("CI-Bot")
        async with httpx.AsyncClient(
            base_url="http://testserver", transport=transport
        ) as ext_http:
            ext_resp = await ext_http.post(
                "/api/v1/integrations/announcements",
                headers={"X-API-Key": key_res["api_key"]},
                json={"title": "Build 42 Passed", "content": "Release ready on LAN."},
            )
            assert ext_resp.status_code == 201

        # 7. Bob logs out and revoked token is rejected.
        await bob_client.logout()
        bob_client.token = bob_reg["access_token"]
        with pytest.raises(ApiClientError) as exc_info:
            await bob_client.fetch_workspace_snapshot()
        assert exc_info.value.status_code == 401
    finally:
        await db.close()
