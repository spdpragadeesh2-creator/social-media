"""Seed sample users, posts, comments, and encrypted messages when DB is empty."""

from __future__ import annotations

import asyncio

from intrasocial.config import get_settings
from intrasocial.models import Comment, Message, Post, PostVisibility, User, UserRole, utc_now_iso
from intrasocial.security import (
    encrypt_direct_message,
    encrypt_private_bundle,
    generate_identity_keypair,
    hash_password,
)
from intrasocial.storage import Database


async def seed() -> None:
    settings = get_settings()
    db = Database(settings.db_path)
    await db.connect()
    try:
        if await db.count_users() > 0:
            print("Database already contains users; skipping seed.")
            return

        demo_specs = [
            ("alice.chen", "Alice Chen", "Engineering", UserRole.ADMIN, "Platform Lead", "IntraSocialAdmin1!"),
            ("bob.patel", "Bob Patel", "Engineering", UserRole.MEMBER, "Backend Engineer", "IntraSocialUser1!"),
            ("claire.diaz", "Claire Diaz", "Operations", UserRole.MODERATOR, "IT Operations", "IntraSocialOps1!"),
        ]

        created_users: dict[str, tuple[User, object]] = {}
        for uname, dname, dept, role, bio, pw in demo_specs:
            pw_hash, pw_salt = hash_password(pw)
            kp = generate_identity_keypair()
            bundle = encrypt_private_bundle(kp, pw)
            user = User(
                username=uname,
                display_name=dname,
                department=dept,
                role=role,
                bio=bio,
                password_hash=pw_hash,
                password_salt=pw_salt,
                x25519_public_key=kp.x25519_public_b64,
                ed25519_public_key=kp.ed25519_public_b64,
                encrypted_private_bundle=bundle,
            )
            await db.create_user(user)
            created_users[uname] = (user, kp)

        alice, alice_kp = created_users["alice.chen"]
        bob, _bob_kp = created_users["bob.patel"]
        claire, _ = created_users["claire.diaz"]

        post1 = await db.create_post(
            Post(
                author_id=alice.id,
                author_username=alice.username,
                author_display_name=alice.display_name,
                title="Welcome to IntraSocial LAN Workspace",
                content=(
                    "IntraSocial is now live on the local network. Use the Feed for team updates, "
                    "department-scoped posts for internal coordination, and Messages for end-to-end "
                    "encrypted direct conversations."
                ),
                tags=["announcement", "welcome"],
                visibility=PostVisibility.COMPANY,
                department="Engineering",
            )
        )
        await db.create_post(
            Post(
                author_id=bob.id,
                author_username=bob.username,
                author_display_name=bob.display_name,
                title="Engineering Sprint Notes",
                content="Generator-backed feed pagination and X25519 key verification are enabled.",
                tags=["engineering", "security"],
                visibility=PostVisibility.DEPARTMENT,
                department="Engineering",
            )
        )
        await db.create_comment(
            Comment(
                post_id=post1.id,
                author_id=claire.id,
                author_username=claire.username,
                author_display_name=claire.display_name,
                content="Confirmed accessible from the Operations subnet.",
            )
        )

        ts = utc_now_iso()
        envelope = encrypt_direct_message(
            sender_keys=alice_kp,  # type: ignore[arg-type]
            recipient_x25519_public_b64=bob.x25519_public_key,
            plaintext="Hello Bob, this is an end-to-end encrypted test message on IntraSocial.",
            sender_id=alice.id,
            recipient_id=bob.id,
            timestamp=ts,
        )
        await db.store_message(
            Message(
                sender_id=alice.id,
                sender_username=alice.username,
                recipient_id=bob.id,
                recipient_username=bob.username,
                ciphertext_b64=envelope.ciphertext_b64,
                nonce_b64=envelope.nonce_b64,
                salt_b64=envelope.salt_b64,
                signature_b64=envelope.signature_b64,
                sender_x25519_public_key=alice.x25519_public_key,
                sender_ed25519_public_key=alice.ed25519_public_key,
                created_at=ts,
            )
        )
        print("Seeded demo accounts:")
        print("  Admin:     alice.chen / IntraSocialAdmin1!")
        print("  Member:    bob.patel  / IntraSocialUser1!")
        print("  Moderator: claire.diaz / IntraSocialOps1!")
    finally:
        await db.close()


if __name__ == "__main__":
    asyncio.run(seed())
