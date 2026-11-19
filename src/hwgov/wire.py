"""Byte-exact wire formats shared by the Python reference code, the Rust FlexHEG firmware and the RTL.

Normative layout: ARCHITECTURE.md §3.1. Integers are big-endian. Every signed message is signed over
``context || body`` (domain separation); signature lists are ``count u8 || (signer u8 || sig[64])*``.
Signatures are Ed25519 (RFC 8032) via ``cryptography``.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CTX_CLASSIFIER = b"FLEXHEG-CLASSIFIER-v1"
CTX_HEARTBEAT = b"FLEXHEG-HEARTBEAT-v1"
CTX_LICENSE = b"FLEXHEG-LICENSE-v1"
CTX_SNAPSHOT = b"FLEXHEG-SNAPSHOT-v1"
CTX_FWUPDATE = b"FLEXHEG-FWUPDATE-v1"
CTX_LOCATION = b"FLEXHEG-LOCATION-v1"
CTX_WINDOW = b"HWGOV-BWWINDOW-v1"

AWIC_BATCH_MAGIC = b"AWB1"
VERDICT_DENIED = 0
VERDICT_PERMITTED = 1


class WireError(ValueError):
    """Malformed message."""


def _exact(value: bytes, size: int, name: str) -> bytes:
    if len(value) != size:
        raise WireError(f"{name} must be {size} bytes, got {len(value)}")
    return value


# ---------------------------------------------------------------------------------------------------
# Ed25519 helpers
# ---------------------------------------------------------------------------------------------------


def public_bytes(key: Ed25519PrivateKey | Ed25519PublicKey) -> bytes:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign(key: Ed25519PrivateKey, context: bytes, body: bytes) -> bytes:
    return key.sign(context + body)


def verify(public_key: bytes, context: bytes, body: bytes, signature: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, context + body)
    except (InvalidSignature, ValueError):
        return False
    return True


def encode_signatures(signatures: list[tuple[int, bytes]]) -> bytes:
    if len(signatures) > 255:
        raise WireError("too many signatures")
    out = bytearray([len(signatures)])
    for index, sig in signatures:
        out += bytes([index]) + _exact(sig, 64, "signature")
    return bytes(out)


def decode_signatures(data: bytes) -> list[tuple[int, bytes]]:
    if not data:
        raise WireError("missing signature list")
    count = data[0]
    if len(data) != 1 + 65 * count:
        raise WireError("signature list length mismatch")
    return [(data[1 + 65 * i], data[2 + 65 * i : 66 + 65 * i]) for i in range(count)]


def count_valid_quorum(
    context: bytes, body: bytes, signatures: list[tuple[int, bytes]], authorities: list[bytes]
) -> int:
    """Number of *distinct* authorities with a valid signature (duplicates and unknown indices ignored)."""
    valid: set[int] = set()
    for index, sig in signatures:
        if index in valid or index >= len(authorities):
            continue
        if verify(authorities[index], context, body, sig):
            valid.add(index)
    return len(valid)


# ---------------------------------------------------------------------------------------------------
# AWIC batch MAC (verified in silicon by awic_batch_gate)
# ---------------------------------------------------------------------------------------------------


def awic_batch_message(batch_ctr: int, tokens: list[int] | bytes) -> bytes:
    tokens_b = bytes(tokens)
    if not 0 <= batch_ctr < 2**32 or not 1 <= len(tokens_b) <= 255:
        raise WireError("batch counter or token count out of range")
    return AWIC_BATCH_MAGIC + struct.pack(">IB", batch_ctr, len(tokens_b)) + tokens_b


def awic_batch_tag(session_key: bytes, batch_ctr: int, tokens: list[int] | bytes) -> bytes:
    return hmac.new(
        _exact(session_key, 32, "session key"), awic_batch_message(batch_ctr, tokens), hashlib.sha256
    ).digest()


# ---------------------------------------------------------------------------------------------------
# Messages
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ClassifierAuthorization:
    """CPU-TEE inference classifier verdict for one batch (``CLS1``)."""

    model_id: bytes
    batch_ctr: int
    n_tokens: int
    prompt_digest: bytes
    verdict: int
    tee_measurement: bytes

    MAGIC = b"CLS1"
    SIZE = 4 + 32 + 4 + 1 + 32 + 1 + 32

    def body(self) -> bytes:
        return (
            self.MAGIC
            + _exact(self.model_id, 32, "model_id")
            + struct.pack(">IB", self.batch_ctr, self.n_tokens)
            + _exact(self.prompt_digest, 32, "prompt_digest")
            + bytes([self.verdict])
            + _exact(self.tee_measurement, 32, "tee_measurement")
        )

    @classmethod
    def parse(cls, body: bytes) -> ClassifierAuthorization:
        if len(body) != cls.SIZE or body[:4] != cls.MAGIC:
            raise WireError("bad CLS1 body")
        ctr, n = struct.unpack(">IB", body[36:41])
        return cls(body[4:36], ctr, n, body[41:73], body[73], body[74:106])


@dataclass(frozen=True)
class Heartbeat:
    """Quorum-signed "continue" message (``HBT1``)."""

    fleet_id: bytes
    epoch: int
    issued_at: int
    valid_until: int
    policy_version: int
    nonce: bytes

    MAGIC = b"HBT1"
    SIZE = 4 + 32 + 8 + 8 + 8 + 4 + 16

    def body(self) -> bytes:
        return (
            self.MAGIC
            + _exact(self.fleet_id, 32, "fleet_id")
            + struct.pack(">QQQI", self.epoch, self.issued_at, self.valid_until, self.policy_version)
            + _exact(self.nonce, 16, "nonce")
        )

    @classmethod
    def parse(cls, body: bytes) -> Heartbeat:
        if len(body) != cls.SIZE or body[:4] != cls.MAGIC:
            raise WireError("bad HBT1 body")
        epoch, issued, until, policy = struct.unpack(">QQQI", body[36:64])
        return cls(body[4:36], epoch, issued, until, policy, body[64:80])


@dataclass(frozen=True)
class License:
    """Offline FLOP-budget / clock-time operating license (``LIC1``)."""

    device_id: bytes
    license_seq: int
    not_before: int
    not_after: int
    flop_budget_pflop: int
    policy_version: int
    min_fw_version: int
    snapshot_nonce: bytes
    snapshot_digest: bytes

    MAGIC = b"LIC1"
    SIZE = 4 + 32 + 8 + 8 + 8 + 8 + 4 + 4 + 16 + 32

    def body(self) -> bytes:
        return (
            self.MAGIC
            + _exact(self.device_id, 32, "device_id")
            + struct.pack(
                ">QQQQII",
                self.license_seq,
                self.not_before,
                self.not_after,
                self.flop_budget_pflop,
                self.policy_version,
                self.min_fw_version,
            )
            + _exact(self.snapshot_nonce, 16, "snapshot_nonce")
            + _exact(self.snapshot_digest, 32, "snapshot_digest")
        )

    @classmethod
    def parse(cls, body: bytes) -> License:
        if len(body) != cls.SIZE or body[:4] != cls.MAGIC:
            raise WireError("bad LIC1 body")
        seq, nb, na, budget, policy, minfw = struct.unpack(">QQQQII", body[36:76])
        return cls(body[4:36], seq, nb, na, budget, policy, minfw, body[76:92], body[92:124])


@dataclass(frozen=True)
class SnapshotReport:
    """Device-signed weight-shard memory snapshot report (``SNP1``)."""

    device_id: bytes
    report_nonce: bytes
    report_seq: int
    shard_digest: bytes
    flops_used_pflop: int
    fw_version: int
    state: int

    MAGIC = b"SNP1"
    SIZE = 4 + 32 + 16 + 8 + 32 + 8 + 4 + 1

    def body(self) -> bytes:
        return (
            self.MAGIC
            + _exact(self.device_id, 32, "device_id")
            + _exact(self.report_nonce, 16, "report_nonce")
            + struct.pack(">Q", self.report_seq)
            + _exact(self.shard_digest, 32, "shard_digest")
            + struct.pack(">QIB", self.flops_used_pflop, self.fw_version, self.state)
        )

    @classmethod
    def parse(cls, body: bytes) -> SnapshotReport:
        if len(body) != cls.SIZE or body[:4] != cls.MAGIC:
            raise WireError("bad SNP1 body")
        (seq,) = struct.unpack(">Q", body[52:60])
        flops, fw, state = struct.unpack(">QIB", body[92:105])
        return cls(body[4:36], body[36:52], seq, body[60:92], flops, fw, state)


@dataclass(frozen=True)
class FirmwareUpdate:
    """Quorum-signed firmware update header (``FWU1``)."""

    fw_version: int
    image_digest: bytes

    MAGIC = b"FWU1"
    SIZE = 4 + 4 + 32

    def body(self) -> bytes:
        return self.MAGIC + struct.pack(">I", self.fw_version) + _exact(self.image_digest, 32, "image_digest")

    @classmethod
    def parse(cls, body: bytes) -> FirmwareUpdate:
        if len(body) != cls.SIZE or body[:4] != cls.MAGIC:
            raise WireError("bad FWU1 body")
        (version,) = struct.unpack(">I", body[4:8])
        return cls(version, body[8:40])


@dataclass(frozen=True)
class LocationResponse:
    """Device-signed latency-attestation response (``LOC1``)."""

    anchor_id: bytes
    nonce: bytes
    device_id: bytes
    response_seq: int

    MAGIC = b"LOC1"
    SIZE = 4 + 16 + 32 + 32 + 8

    def body(self) -> bytes:
        return (
            self.MAGIC
            + _exact(self.anchor_id, 16, "anchor_id")
            + _exact(self.nonce, 32, "nonce")
            + _exact(self.device_id, 32, "device_id")
            + struct.pack(">Q", self.response_seq)
        )

    @classmethod
    def parse(cls, body: bytes) -> LocationResponse:
        if len(body) != cls.SIZE or body[:4] != cls.MAGIC:
            raise WireError("bad LOC1 body")
        (seq,) = struct.unpack(">Q", body[84:92])
        return cls(body[4:20], body[20:52], body[52:84], seq)


@dataclass(frozen=True)
class WindowTicket:
    """Quorum-signed high-bandwidth maintenance-window ticket (``WIN1``)."""

    pod_id: bytes
    window_seq: int
    start: int
    duration_s: int

    MAGIC = b"WIN1"
    SIZE = 4 + 16 + 4 + 8 + 4

    def body(self) -> bytes:
        return (
            self.MAGIC
            + _exact(self.pod_id, 16, "pod_id")
            + struct.pack(">IQI", self.window_seq, self.start, self.duration_s)
        )

    @classmethod
    def parse(cls, body: bytes) -> WindowTicket:
        if len(body) != cls.SIZE or body[:4] != cls.MAGIC:
            raise WireError("bad WIN1 body")
        seq, start, duration = struct.unpack(">IQI", body[20:36])
        return cls(body[4:20], seq, start, duration)
