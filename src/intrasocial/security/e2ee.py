"""End-to-end encryption engine using X25519, Ed25519, HKDF-SHA256, and AES-256-GCM."""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

_HKDF_INFO = b"intrasocial-e2ee-dm-v1"
_BUNDLE_VERSION = 1


class E2EEError(Exception):
    """Base error for end-to-end encryption operations."""


class KeyUnlockError(E2EEError):
    """Raised when private key bundle cannot be decrypted with the provided password."""


class DecryptionError(E2EEError):
    """Raised when ciphertext fails AEAD authentication or signature verification."""


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


@dataclass
class IdentityKeyPair:
    """Client-side identity keys for X25519 key agreement and Ed25519 signatures."""

    x25519_private: x25519.X25519PrivateKey
    x25519_public_b64: str
    ed25519_private: ed25519.Ed25519PrivateKey
    ed25519_public_b64: str

    def export_private_bytes(self) -> tuple[bytes, bytes]:
        """Return raw 32-byte private keys for X25519 and Ed25519."""
        x_raw = self.x25519_private.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        ed_raw = self.ed25519_private.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return x_raw, ed_raw

    @classmethod
    def from_private_bytes(cls, x_raw: bytes, ed_raw: bytes) -> "IdentityKeyPair":
        """Reconstruct keypair from raw 32-byte private keys."""
        x_priv = x25519.X25519PrivateKey.from_private_bytes(x_raw)
        ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(ed_raw)
        x_pub = x_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        ed_pub = ed_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return cls(
            x25519_private=x_priv,
            x25519_public_b64=_b64e(x_pub),
            ed25519_private=ed_priv,
            ed25519_public_b64=_b64e(ed_pub),
        )


@dataclass(frozen=True)
class EncryptedEnvelope:
    """Ciphertext and cryptographic metadata transmitted to the relay server."""

    ciphertext_b64: str
    nonce_b64: str
    salt_b64: str
    signature_b64: str


def generate_identity_keypair() -> IdentityKeyPair:
    """Generate fresh X25519 and Ed25519 keypairs for a user."""
    x_priv = x25519.X25519PrivateKey.generate()
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    x_pub = x_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    ed_pub = ed_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return IdentityKeyPair(
        x25519_private=x_priv,
        x25519_public_b64=_b64e(x_pub),
        ed25519_private=ed_priv,
        ed25519_public_b64=_b64e(ed_pub),
    )


def _derive_wrapping_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_private_bundle(keypair: IdentityKeyPair, password: str) -> str:
    """Encrypt user private keys locally with a password-derived AES-256-GCM key."""
    if not password:
        raise KeyUnlockError("Password is required to protect private keys.")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    wrapping_key = _derive_wrapping_key(password, salt)
    x_raw, ed_raw = keypair.export_private_bytes()
    payload = json.dumps(
        {
            "x25519_priv": _b64e(x_raw),
            "ed25519_priv": _b64e(ed_raw),
        },
        separators=(",", ":"),
    ).encode("utf-8")
    aad = f"bundle-v{_BUNDLE_VERSION}".encode("ascii")
    ciphertext = AESGCM(wrapping_key).encrypt(nonce, payload, aad)
    return json.dumps(
        {
            "v": _BUNDLE_VERSION,
            "salt": _b64e(salt),
            "nonce": _b64e(nonce),
            "ct": _b64e(ciphertext),
        },
        separators=(",", ":"),
    )


def decrypt_private_bundle(bundle_json: str, password: str) -> IdentityKeyPair:
    """Decrypt a stored private key bundle using the user's password."""
    try:
        bundle = json.loads(bundle_json)
        salt = _b64d(bundle["salt"])
        nonce = _b64d(bundle["nonce"])
        ciphertext = _b64d(bundle["ct"])
        version = int(bundle["v"])
    except Exception as exc:
        raise KeyUnlockError("Corrupted private key bundle.") from exc

    wrapping_key = _derive_wrapping_key(password, salt)
    aad = f"bundle-v{version}".encode("ascii")
    try:
        plaintext = AESGCM(wrapping_key).decrypt(nonce, ciphertext, aad)
        data = json.loads(plaintext.decode("utf-8"))
        return IdentityKeyPair.from_private_bytes(
            _b64d(data["x25519_priv"]),
            _b64d(data["ed25519_priv"]),
        )
    except (InvalidTag, KeyError, ValueError) as exc:
        raise KeyUnlockError("Unable to unlock private keys with supplied credentials.") from exc


def _derive_message_key(
    own_x25519_private: x25519.X25519PrivateKey,
    peer_x25519_public_b64: str,
    salt: bytes,
) -> bytes:
    peer_pub = x25519.X25519PublicKey.from_public_bytes(_b64d(peer_x25519_public_b64))
    shared_secret = own_x25519_private.exchange(peer_pub)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=_HKDF_INFO,
    )
    return hkdf.derive(shared_secret)


def _message_aad(sender_id: str, recipient_id: str, timestamp: str) -> bytes:
    return f"{sender_id}|{recipient_id}|{timestamp}".encode("utf-8")


def _signature_transcript(
    ciphertext: bytes,
    nonce: bytes,
    salt: bytes,
    aad: bytes,
) -> bytes:
    return ciphertext + b"|" + nonce + b"|" + salt + b"|" + aad


def encrypt_direct_message(
    sender_keys: IdentityKeyPair,
    recipient_x25519_public_b64: str,
    plaintext: str,
    sender_id: str,
    recipient_id: str,
    timestamp: str,
) -> EncryptedEnvelope:
    """Encrypt and sign a direct message for the recipient using X25519 + AES-256-GCM."""
    if not plaintext or not plaintext.strip():
        raise E2EEError("Message body cannot be empty.")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    message_key = _derive_message_key(
        sender_keys.x25519_private,
        recipient_x25519_public_b64,
        salt,
    )
    aad = _message_aad(sender_id, recipient_id, timestamp)
    ciphertext = AESGCM(message_key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    transcript = _signature_transcript(ciphertext, nonce, salt, aad)
    signature = sender_keys.ed25519_private.sign(transcript)
    return EncryptedEnvelope(
        ciphertext_b64=_b64e(ciphertext),
        nonce_b64=_b64e(nonce),
        salt_b64=_b64e(salt),
        signature_b64=_b64e(signature),
    )


def decrypt_direct_message(
    own_keys: IdentityKeyPair,
    peer_x25519_public_b64: str,
    sender_ed25519_public_b64: str,
    ciphertext_b64: str,
    nonce_b64: str,
    salt_b64: str,
    signature_b64: str,
    sender_id: str,
    recipient_id: str,
    timestamp: str,
) -> str:
    """Verify sender signature and decrypt an E2EE direct message envelope."""
    try:
        ciphertext = _b64d(ciphertext_b64)
        nonce = _b64d(nonce_b64)
        salt = _b64d(salt_b64)
        signature = _b64d(signature_b64)
    except Exception as exc:
        raise DecryptionError("Malformed encrypted message encoding.") from exc

    aad = _message_aad(sender_id, recipient_id, timestamp)
    transcript = _signature_transcript(ciphertext, nonce, salt, aad)

    # Verify sender authenticity before decrypting ciphertext.
    try:
        sender_ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(
            _b64d(sender_ed25519_public_b64)
        )
        sender_ed_pub.verify(signature, transcript)
    except (InvalidSignature, ValueError) as exc:
        raise DecryptionError("Sender signature verification failed.") from exc

    try:
        message_key = _derive_message_key(
            own_keys.x25519_private,
            peer_x25519_public_b64,
            salt,
        )
        plaintext_bytes = AESGCM(message_key).decrypt(nonce, ciphertext, aad)
        return plaintext_bytes.decode("utf-8")
    except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
        raise DecryptionError("Failed to decrypt message ciphertext.") from exc
