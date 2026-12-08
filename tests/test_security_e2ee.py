"""Security, decorator, and E2EE cryptographic tests."""

from __future__ import annotations

import pytest

from intrasocial.models import User, UserRole
from intrasocial.security import (
    AuthenticationError,
    AuthorizationError,
    DecryptionError,
    KeyUnlockError,
    RateLimitError,
    TokenError,
    create_access_token,
    decrypt_direct_message,
    decrypt_private_bundle,
    encrypt_direct_message,
    encrypt_private_bundle,
    generate_identity_keypair,
    hash_password,
    rate_limit,
    require_api_key,
    require_auth,
    require_roles,
    verify_access_token,
    verify_password,
)


def test_password_and_token_lifecycle() -> None:
    pw_hash, pw_salt = hash_password("StrongPass123!")
    assert verify_password("StrongPass123!", pw_hash, pw_salt)
    assert not verify_password("WrongPass123!", pw_hash, pw_salt)

    secret = "test-secret-key"
    token = create_access_token("usr_1", "alice", "admin", secret, ttl_seconds=60)
    claims = verify_access_token(token, secret)
    assert claims["sub"] == "usr_1"
    assert claims["role"] == "admin"

    with pytest.raises(TokenError):
        verify_access_token(token + "tamper", secret)


def test_e2ee_bundle_and_message_roundtrip_and_tamper() -> None:
    alice_keys = generate_identity_keypair()
    bob_keys = generate_identity_keypair()
    eve_keys = generate_identity_keypair()

    bundle = encrypt_private_bundle(alice_keys, "AliceSecret99!")
    unlocked = decrypt_private_bundle(bundle, "AliceSecret99!")
    assert unlocked.x25519_public_b64 == alice_keys.x25519_public_b64

    with pytest.raises(KeyUnlockError):
        decrypt_private_bundle(bundle, "WrongPassword!")

    ts = "2026-12-07T10:00:00+00:00"
    env = encrypt_direct_message(
        sender_keys=alice_keys,
        recipient_x25519_public_b64=bob_keys.x25519_public_b64,
        plaintext="Confidential LAN deployment key: 9842-ALPHA",
        sender_id="usr_alice",
        recipient_id="usr_bob",
        timestamp=ts,
    )

    # Bob decrypts incoming message.
    bob_plain = decrypt_direct_message(
        own_keys=bob_keys,
        peer_x25519_public_b64=alice_keys.x25519_public_b64,
        sender_ed25519_public_b64=alice_keys.ed25519_public_b64,
        ciphertext_b64=env.ciphertext_b64,
        nonce_b64=env.nonce_b64,
        salt_b64=env.salt_b64,
        signature_b64=env.signature_b64,
        sender_id="usr_alice",
        recipient_id="usr_bob",
        timestamp=ts,
    )
    assert bob_plain == "Confidential LAN deployment key: 9842-ALPHA"

    # Alice can also decrypt her own sent message using Bob's public key.
    alice_plain = decrypt_direct_message(
        own_keys=alice_keys,
        peer_x25519_public_b64=bob_keys.x25519_public_b64,
        sender_ed25519_public_b64=alice_keys.ed25519_public_b64,
        ciphertext_b64=env.ciphertext_b64,
        nonce_b64=env.nonce_b64,
        salt_b64=env.salt_b64,
        signature_b64=env.signature_b64,
        sender_id="usr_alice",
        recipient_id="usr_bob",
        timestamp=ts,
    )
    assert alice_plain == bob_plain

    # Eve cannot decrypt the message.
    with pytest.raises(DecryptionError):
        decrypt_direct_message(
            own_keys=eve_keys,
            peer_x25519_public_b64=alice_keys.x25519_public_b64,
            sender_ed25519_public_b64=alice_keys.ed25519_public_b64,
            ciphertext_b64=env.ciphertext_b64,
            nonce_b64=env.nonce_b64,
            salt_b64=env.salt_b64,
            signature_b64=env.signature_b64,
            sender_id="usr_alice",
            recipient_id="usr_bob",
            timestamp=ts,
        )

    # AAD tampering (changed timestamp) must fail authentication.
    with pytest.raises(DecryptionError):
        decrypt_direct_message(
            own_keys=bob_keys,
            peer_x25519_public_b64=alice_keys.x25519_public_b64,
            sender_ed25519_public_b64=alice_keys.ed25519_public_b64,
            ciphertext_b64=env.ciphertext_b64,
            nonce_b64=env.nonce_b64,
            salt_b64=env.salt_b64,
            signature_b64=env.signature_b64,
            sender_id="usr_alice",
            recipient_id="usr_bob",
            timestamp="2026-12-07T10:00:01+00:00",
        )


def test_security_decorators() -> None:
    member = User(id="u1", username="member1", role=UserRole.MEMBER)
    admin = User(id="u2", username="admin1", role=UserRole.ADMIN)

    @require_auth
    def protected_op(current_user: User | None = None) -> str:
        assert current_user is not None
        return current_user.username

    with pytest.raises(AuthenticationError):
        protected_op(current_user=None)
    assert protected_op(current_user=member) == "member1"

    @require_roles(UserRole.ADMIN)
    def admin_op(current_user: User | None = None) -> str:
        return "ok"

    with pytest.raises(AuthorizationError):
        admin_op(current_user=member)
    assert admin_op(current_user=admin) == "ok"

    @require_api_key
    def integration_op(api_key_record: dict | None = None) -> str:
        return "accepted"

    with pytest.raises(AuthenticationError):
        integration_op(api_key_record=None)
    assert integration_op(api_key_record={"is_active": True}) == "accepted"

    @rate_limit(max_calls=2, window_seconds=60, key_fn=lambda: "fixed")
    def throttled() -> str:
        return "pong"

    assert throttled() == "pong"
    assert throttled() == "pong"
    with pytest.raises(RateLimitError):
        throttled()
