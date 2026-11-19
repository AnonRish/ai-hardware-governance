"""Multi-recipient sealed payloads: AES-256-GCM content encryption + X25519/HKDF key wrapping.

A payload is encrypted once under a fresh content key; the content key is wrapped separately for each
recipient (e.g. the isolated inference cluster and the secure recomputation enclave) with an ephemeral
X25519 key agreement and HKDF-SHA256. Request metadata (model id, lengths, request id) is bound as AES-GCM
associated data, so the router can read and enforce metadata but can neither read nor alter the payload.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class SealingError(ValueError):
    """Decryption or format failure."""


def x25519_public(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _kek(shared: bytes, recipient_id: bytes, ephemeral_pub: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=b"hwgov-seal-v1", info=recipient_id + ephemeral_pub
    ).derive(shared)


@dataclass(frozen=True)
class SealedPayload:
    """Ciphertext plus one wrapped content key per recipient."""

    ephemeral_pub: bytes
    nonce: bytes
    ciphertext: bytes
    wrapped: tuple[tuple[bytes, bytes, bytes], ...]  # (recipient_id, wrap_nonce, wrapped_key)

    def to_bytes(self) -> bytes:
        out = bytearray(
            self.ephemeral_pub + self.nonce + struct.pack(">I", len(self.ciphertext)) + self.ciphertext
        )
        out += bytes([len(self.wrapped)])
        for recipient, wrap_nonce, wrapped in self.wrapped:
            out += bytes([len(recipient)]) + recipient + wrap_nonce + wrapped
        return bytes(out)


def seal(
    plaintext: bytes,
    associated: bytes,
    recipients: dict[bytes, bytes],
    ephemeral: X25519PrivateKey | None = None,
) -> SealedPayload:
    """Encrypt ``plaintext`` bound to ``associated`` for every ``recipient_id -> X25519 public key``."""
    if not recipients:
        raise SealingError("at least one recipient required")
    eph = ephemeral or X25519PrivateKey.generate()
    eph_pub = x25519_public(eph)
    content_key = AESGCM.generate_key(256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(content_key).encrypt(nonce, plaintext, associated)
    wrapped = []
    for recipient_id, public in sorted(recipients.items()):
        shared = eph.exchange(X25519PublicKey.from_public_bytes(public))
        wrap_nonce = os.urandom(12)
        wrapped_key = AESGCM(_kek(shared, recipient_id, eph_pub)).encrypt(wrap_nonce, content_key, associated)
        wrapped.append((recipient_id, wrap_nonce, wrapped_key))
    return SealedPayload(eph_pub, nonce, ciphertext, tuple(wrapped))


def open_sealed(
    sealed: SealedPayload, associated: bytes, recipient_id: bytes, private: X25519PrivateKey
) -> bytes:
    """Decrypt as ``recipient_id``; raises ``SealingError`` on any authentication failure."""
    for rid, wrap_nonce, wrapped_key in sealed.wrapped:
        if rid != recipient_id:
            continue
        try:
            shared = private.exchange(X25519PublicKey.from_public_bytes(sealed.ephemeral_pub))
            content_key = AESGCM(_kek(shared, recipient_id, sealed.ephemeral_pub)).decrypt(
                wrap_nonce, wrapped_key, associated
            )
            return AESGCM(content_key).decrypt(sealed.nonce, sealed.ciphertext, associated)
        except Exception as exc:  # cryptography raises InvalidTag (and ValueError on bad keys)
            raise SealingError("authentication failed") from exc
    raise SealingError("not a recipient of this payload")
