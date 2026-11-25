"""Annex C cycle leases and the messages around them (ACL1, ACG1, SUS1, RCP1), Python reference side.

* ``ACL1`` — the operating certificate of FLI Annex C (number of allowed clock cycles, target chip,
  authorization ID; plus this repository's key profile, mode, workload mask, capabilities quota, lag policy,
  cleared checkpoint, ruleset, minimum firmware and a ``not_after`` validity end on the guarantee processor's
  secure clock). Signed with Ed25519 by the device's lease authority set: one State key (Annex C.1), one
  Agency key (Annex C.2) or a t-of-n multi-party quorum (MIRI26 Notes on XV).
* ``ACG1`` — the MACed copy the guarantee processor hands to ``cycle_auth_gate`` (HMAC-SHA256 under K_gate).
* ``SUS1`` — a signed suspension order (FLI Art. 6, 7.11, 8, 16), reversible by a fresh lease (Art. 6.3). Its
  ``min_authorization_id`` voids every lease issued before the order, so a stockpiled lease cannot lift it.
* ``RCP1`` — a hardware meter reading MACed by silicon (K_tel) and countersigned by the device key.

All layouts come from ``specs/protocol_schema.json`` via :mod:`hwgov.annexc.schema`. Integers are exact Python
``int``s; nothing here uses floating point.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Sequence
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from hwgov.annexc.schema import (
    SCHEMA,
    EnforcementMode,
    KeyProfile,
    LagPolicy,
    SchemaError,
    SuspensionArticle,
    WorkloadClass,
    decode,
    encode,
)
from hwgov.wire import WireError, count_valid_quorum, decode_signatures, encode_signatures, sign, verify

ACL1 = SCHEMA.message("ACL1")
ACG1 = SCHEMA.message("ACG1")
SUS1 = SCHEMA.message("SUS1")
RCP1 = SCHEMA.message("RCP1")

CTX_LEASE = ACL1.context or b""
CTX_SUSPEND = SUS1.context or b""
CTX_RECEIPT = RCP1.context or b""
ACG1_MAGIC = ACG1.magic
CANONICAL_MODE1_MASK = SCHEMA.constants["canonical_mode1_workload_mask"]
REPLAY_WINDOW_BITS = SCHEMA.constants["replay_window_bits"]
KDF_SALT = SCHEMA.kdf["salt"].encode("ascii")
GATE_KEY_LABEL = SCHEMA.kdf["gate_mac_label"].encode("ascii")
TELEMETRY_KEY_LABEL = SCHEMA.kdf["telemetry_mac_label"].encode("ascii")
DEVICE_ID_LABEL = b"flexheg/device-id"
U64_MAX = (1 << 64) - 1


class LeaseError(ValueError):
    """A lease, suspension order or receipt is malformed, mis-signed or violates a protocol constraint."""


def is_capabilities_class(workload_class: int) -> bool:
    """PAI Supplement C default: unknown / ambiguous and reserved codes count as capabilities."""
    return workload_class in SCHEMA.capabilities_classes


def is_internal_class(workload_class: int) -> bool:
    """PAI Supplement D: internal deployment = every class except external serving and safeguard monitors."""
    return workload_class in SCHEMA.internal_classes


# ---------------------------------------------------------------------------------------------------
# Key derivation (mirrors flexheg_fw::hsm, HKDF-SHA256 with explicit labels)
# ---------------------------------------------------------------------------------------------------


def derive_device_key(root_seed: bytes, label: bytes, boot_counter: int) -> bytes:
    """HKDF-SHA256(ikm = root seed, salt = "flexheg-kdf-v1", info = label || boot_counter BE u64)."""
    if len(root_seed) != 32 or not 0 <= boot_counter <= U64_MAX:
        raise LeaseError("root seed must be 32 bytes and the boot counter a u64")
    hkdf = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=KDF_SALT, info=label + boot_counter.to_bytes(8, "big")
    )
    return hkdf.derive(root_seed)


def gate_key(root_seed: bytes, boot_counter: int) -> bytes:
    return derive_device_key(root_seed, GATE_KEY_LABEL, boot_counter)


def telemetry_key(root_seed: bytes, boot_counter: int) -> bytes:
    return derive_device_key(root_seed, TELEMETRY_KEY_LABEL, boot_counter)


# ---------------------------------------------------------------------------------------------------
# ACL1 lease
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Lease:
    """An Annex C cycle lease (``ACL1`` body)."""

    target_chip_id: bytes
    authorization_id: int
    key_profile: KeyProfile
    mode: EnforcementMode
    workload_mask: int
    lag_policy: LagPolicy
    allowed_cycles: int
    cap_quota_cycles: int
    cleared_ckpt_digest: bytes
    ruleset_version: int
    min_fw_version: int
    not_after: int  # validity end, guarantee-processor secure clock (seconds); the gate itself has no clock

    def validate(self) -> None:
        """Enforce every ACL1 constraint of the schema (the firmware and silicon enforce the same set)."""
        if self.authorization_id < 1:
            raise LeaseError("authorization_id must be >= 1")
        if not 1 <= self.not_after <= U64_MAX:
            raise LeaseError("not_after must be a non-zero u64")
        # Plain ints are accepted for the enum fields, but only with a defined code (as in the firmware).
        if int(self.key_profile) not in {p.value for p in KeyProfile}:
            raise LeaseError(f"key_profile {int(self.key_profile)} is not a defined profile")
        if int(self.lag_policy) not in {p.value for p in LagPolicy}:
            raise LeaseError(f"lag_policy {int(self.lag_policy)} is not a defined policy")
        if self.mode not in (EnforcementMode.ANNEX_C_CYCLE_LEASE, EnforcementMode.VCAD_QUOTA_GATED):
            raise LeaseError("a lease must be mode ANNEX_C_CYCLE_LEASE or VCAD_QUOTA_GATED")
        if self.allowed_cycles < 1:
            raise LeaseError("allowed_cycles must be >= 1")
        if self.cap_quota_cycles > self.allowed_cycles:
            raise LeaseError("cap_quota_cycles must not exceed allowed_cycles")
        if not 0 <= self.workload_mask <= 0xFF:
            raise LeaseError("workload_mask is a u8")
        if self.mode == EnforcementMode.ANNEX_C_CYCLE_LEASE and (
            self.workload_mask != CANONICAL_MODE1_MASK
            or self.cap_quota_cycles != self.allowed_cycles
            or self.lag_policy != LagPolicy.NONE
        ):
            raise LeaseError("mode-1 leases must be canonical (mask 0xFF, quota = cycles, no lag policy)")

    def body(self) -> bytes:
        self.validate()
        try:
            return encode(
                ACL1,
                {
                    "target_chip_id": self.target_chip_id,
                    "authorization_id": self.authorization_id,
                    "key_profile": int(self.key_profile),
                    "mode": int(self.mode),
                    "workload_mask": self.workload_mask,
                    "lag_policy": int(self.lag_policy),
                    "allowed_cycles": self.allowed_cycles,
                    "cap_quota_cycles": self.cap_quota_cycles,
                    "cleared_ckpt_digest": self.cleared_ckpt_digest,
                    "ruleset_version": self.ruleset_version,
                    "min_fw_version": self.min_fw_version,
                    "not_after": self.not_after,
                },
            )
        except SchemaError as exc:
            raise LeaseError(str(exc)) from exc

    @classmethod
    def parse(cls, body: bytes) -> Lease:
        try:
            v = decode(ACL1, body)
            lease = cls(
                target_chip_id=_b(v["target_chip_id"]),
                authorization_id=_i(v["authorization_id"]),
                key_profile=KeyProfile(_i(v["key_profile"])),
                mode=EnforcementMode(_i(v["mode"])),
                workload_mask=_i(v["workload_mask"]),
                lag_policy=LagPolicy(_i(v["lag_policy"])),
                allowed_cycles=_i(v["allowed_cycles"]),
                cap_quota_cycles=_i(v["cap_quota_cycles"]),
                cleared_ckpt_digest=_b(v["cleared_ckpt_digest"]),
                ruleset_version=_i(v["ruleset_version"]),
                min_fw_version=_i(v["min_fw_version"]),
                not_after=_i(v["not_after"]),
            )
        except (SchemaError, ValueError) as exc:
            raise LeaseError(f"bad ACL1 body: {exc}") from exc
        lease.validate()
        return lease

    @classmethod
    def annex_c(
        cls,
        chip_id: bytes,
        authorization_id: int,
        cycles: int,
        profile: KeyProfile,
        *,
        not_after: int,
        ruleset_version: int = 1,
        min_fw_version: int = 1,
    ) -> Lease:
        """A canonical mode-1 lease: cycles only (FLI Annex C as written), valid until ``not_after``."""
        return cls(
            chip_id,
            authorization_id,
            profile,
            EnforcementMode.ANNEX_C_CYCLE_LEASE,
            CANONICAL_MODE1_MASK,
            LagPolicy.NONE,
            cycles,
            cycles,
            bytes(32),
            ruleset_version,
            min_fw_version,
            not_after,
        )


def mask_of(classes: Sequence[WorkloadClass | int]) -> int:
    out = 0
    for workload_class in classes:
        out |= 1 << int(workload_class)
    return out


def _b(value: object) -> bytes:
    if not isinstance(value, bytes):
        raise LeaseError("bytes field expected")
    return value


def _i(value: object) -> int:
    if not isinstance(value, int):
        raise LeaseError("integer field expected")
    return value


# ---------------------------------------------------------------------------------------------------
# Signed messages (body || signature list), profile-aware verification
# ---------------------------------------------------------------------------------------------------


def sign_quorum(
    body: bytes, context: bytes, keys: Sequence[Ed25519PrivateKey], signers: Sequence[int]
) -> bytes:
    """``body || count || (index || Ed25519(context || body))*`` for the chosen signer indices."""
    return body + encode_signatures([(i, sign(keys[i], context, body)) for i in signers])


@dataclass(frozen=True)
class LeaseAuthority:
    """The authority set a device is provisioned with for leases and suspension orders."""

    profile: KeyProfile
    public_keys: tuple[bytes, ...]
    threshold: int

    def __post_init__(self) -> None:
        if not self.public_keys or not 1 <= self.threshold <= len(self.public_keys):
            raise LeaseError("authority set needs >= 1 key and 1 <= threshold <= n")
        if len(set(self.public_keys)) != len(self.public_keys):
            # Signers are counted by index: a key listed twice would let one party count twice.
            raise LeaseError("authority keys must be distinct")
        if self.profile != KeyProfile.MULTI_PARTY_QUORUM and self.threshold != 1:
            raise LeaseError("single-issuer profiles (State, Agency) use threshold 1")

    def verify(self, message: bytes, size: int, context: bytes) -> bytes:
        """Return the body if a quorum of distinct authorities signed it; raise otherwise."""
        if len(message) < size + 1:
            raise LeaseError("message too short")
        body, sigs = message[:size], message[size:]
        try:
            signatures = decode_signatures(sigs)
        except WireError as exc:
            raise LeaseError(str(exc)) from exc
        valid = count_valid_quorum(context, body, signatures, list(self.public_keys))
        if valid < self.threshold:
            raise LeaseError(f"QuorumNotMet({valid}/{self.threshold})")
        return body


def verify_lease(message: bytes, authority: LeaseAuthority) -> Lease:
    lease = Lease.parse(authority.verify(message, ACL1.size, CTX_LEASE))
    if lease.key_profile != authority.profile:
        raise LeaseError("lease names a different key profile")
    return lease


# ---------------------------------------------------------------------------------------------------
# ACG1 gate-programming message (verified in silicon)
# ---------------------------------------------------------------------------------------------------


def gate_message(lease_body: bytes, k_gate: bytes) -> bytes:
    """``"ACG1" || ACL1 body || HMAC-SHA256(K_gate, "ACG1" || ACL1 body)`` (``ACG1.size`` bytes)."""
    if len(lease_body) != ACL1.size or len(k_gate) != 32:
        raise LeaseError(f"ACG1 needs a {ACL1.size}-byte ACL1 body and a 32-byte key")
    head = ACG1_MAGIC + lease_body
    return head + hmac.new(k_gate, head, hashlib.sha256).digest()


def open_gate_message(message: bytes, k_gate: bytes) -> Lease:
    """Silicon-equivalent check of an ACG1 message: framing, magic, constant-time tag compare."""
    try:
        v = decode(ACG1, message)
    except SchemaError as exc:
        raise LeaseError(str(exc)) from exc
    head = message[: ACG1.field("tag").offset]
    expected = hmac.new(k_gate, head, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, _b(v["tag"])):
        raise LeaseError("ACG1 tag mismatch")
    return Lease.parse(_b(v["lease"]))


# ---------------------------------------------------------------------------------------------------
# SUS1 suspension orders
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class SuspensionOrder:
    target_chip_id: bytes
    order_id: int
    article: SuspensionArticle
    issued_at: int
    reason_digest: bytes
    min_authorization_id: int  # every lease with a smaller ID is void on the chip from now on

    def validate(self) -> None:
        if self.order_id < 1:
            raise LeaseError("order_id must be >= 1")
        if self.min_authorization_id < 1:
            raise LeaseError("min_authorization_id must be >= 1")

    def body(self) -> bytes:
        self.validate()
        try:
            return encode(
                SUS1,
                {
                    "target_chip_id": self.target_chip_id,
                    "order_id": self.order_id,
                    "article": int(self.article),
                    "issued_at": self.issued_at,
                    "reason_digest": self.reason_digest,
                    "min_authorization_id": self.min_authorization_id,
                },
            )
        except SchemaError as exc:
            raise LeaseError(str(exc)) from exc

    @classmethod
    def parse(cls, body: bytes) -> SuspensionOrder:
        try:
            v = decode(SUS1, body)
            order = cls(
                _b(v["target_chip_id"]),
                _i(v["order_id"]),
                SuspensionArticle(_i(v["article"])),
                _i(v["issued_at"]),
                _b(v["reason_digest"]),
                _i(v["min_authorization_id"]),
            )
        except (SchemaError, ValueError) as exc:
            raise LeaseError(f"bad SUS1 body: {exc}") from exc
        order.validate()
        return order


def verify_suspension(message: bytes, authority: LeaseAuthority) -> SuspensionOrder:
    return SuspensionOrder.parse(authority.verify(message, SUS1.size, CTX_SUSPEND))


# ---------------------------------------------------------------------------------------------------
# RCP1 receipts
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Receipt:
    """A cumulative hardware meter reading (``RCP1`` body)."""

    chip_id: bytes
    authorization_id: int
    receipt_seq: int
    ckpt_epoch: int
    ckpt_digest: bytes
    active_cycles: tuple[int, int, int, int, int, int, int, int]
    whole_chip_idle_cycles: int
    stalled_cycles: int
    total_cycles: int

    def body(self) -> bytes:
        try:
            return encode(
                RCP1,
                {
                    "chip_id": self.chip_id,
                    "authorization_id": self.authorization_id,
                    "receipt_seq": self.receipt_seq,
                    "ckpt_epoch": self.ckpt_epoch,
                    "ckpt_digest": self.ckpt_digest,
                    "active_cycles": self.active_cycles,
                    "whole_chip_idle_cycles": self.whole_chip_idle_cycles,
                    "stalled_cycles": self.stalled_cycles,
                    "total_cycles": self.total_cycles,
                },
            )
        except SchemaError as exc:
            raise LeaseError(str(exc)) from exc

    @classmethod
    def parse(cls, body: bytes) -> Receipt:
        try:
            v = decode(RCP1, body)
            active = v["active_cycles"]
            if not isinstance(active, tuple) or len(active) != 8:
                raise LeaseError("active_cycles must hold 8 counters")
            receipt = cls(
                _b(v["chip_id"]),
                _i(v["authorization_id"]),
                _i(v["receipt_seq"]),
                _i(v["ckpt_epoch"]),
                _b(v["ckpt_digest"]),
                (active[0], active[1], active[2], active[3], active[4], active[5], active[6], active[7]),
                _i(v["whole_chip_idle_cycles"]),
                _i(v["stalled_cycles"]),
                _i(v["total_cycles"]),
            )
        except SchemaError as exc:
            raise LeaseError(f"bad RCP1 body: {exc}") from exc
        receipt.check_partition()
        return receipt

    def check_partition(self) -> None:
        """Silicon invariants: sum(active) + idle <= total and stalled <= total."""
        if sum(self.active_cycles) + self.whole_chip_idle_cycles > self.total_cycles:
            raise LeaseError("receipt: active + idle cycles exceed total cycles")
        if self.stalled_cycles > self.total_cycles:
            raise LeaseError("receipt: stalled cycles exceed total cycles")


def receipt_tag(k_tel: bytes, body: bytes) -> bytes:
    return hmac.new(k_tel, body, hashlib.sha256).digest()


def receipt_tag_ok(k_tel: bytes, body: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(receipt_tag(k_tel, body), tag)


def device_id_of(attest_public: bytes) -> bytes:
    """The FlexHEG device ID of an attestation key (mirrors ``flexheg_fw::hsm::KeyManager::device_id``)."""
    return hashlib.sha256(DEVICE_ID_LABEL + attest_public).digest()


def verify_receipt_signature(attest_public: bytes, body: bytes, signature: bytes) -> Receipt:
    """Auditor side: check the device countersignature, that the receipt names the chip whose attestation
    key countersigned it (its device ID), then parse and check the partition."""
    if not verify(attest_public, CTX_RECEIPT, body, signature):
        raise LeaseError("receipt countersignature invalid")
    receipt = Receipt.parse(body)
    if not hmac.compare_digest(receipt.chip_id, device_id_of(attest_public)):
        raise LeaseError("receipt chip ID is not the countersigning key's device ID")
    return receipt


@dataclass(frozen=True)
class ReceiptDelta:
    """Cycles attributed to one lease between two consecutive receipts of the same chip."""

    authorization_id: int
    active_cycles: tuple[int, ...]
    whole_chip_idle_cycles: int
    stalled_cycles: int
    total_cycles: int
    same_checkpoint: bool


def receipt_delta(older: Receipt, newer: Receipt) -> ReceiptDelta:
    """Meters are cumulative and monotonic; anything else is evidence of tampering or replay."""
    if older.chip_id != newer.chip_id:
        raise LeaseError("receipts from different chips")
    if newer.receipt_seq <= older.receipt_seq:
        raise LeaseError("receipt sequence did not increase (replay or reorder)")
    pairs = [
        *zip(older.active_cycles, newer.active_cycles, strict=True),
        (older.whole_chip_idle_cycles, newer.whole_chip_idle_cycles),
        (older.stalled_cycles, newer.stalled_cycles),
        (older.total_cycles, newer.total_cycles),
    ]
    if any(b < a for a, b in pairs):
        raise LeaseError("a hardware meter decreased between receipts")
    return ReceiptDelta(
        authorization_id=newer.authorization_id,
        active_cycles=tuple(b - a for a, b in zip(older.active_cycles, newer.active_cycles, strict=True)),
        whole_chip_idle_cycles=newer.whole_chip_idle_cycles - older.whole_chip_idle_cycles,
        stalled_cycles=newer.stalled_cycles - older.stalled_cycles,
        total_cycles=newer.total_cycles - older.total_cycles,
        same_checkpoint=(older.ckpt_epoch == newer.ckpt_epoch and older.ckpt_digest == newer.ckpt_digest),
    )


# ---------------------------------------------------------------------------------------------------
# Anti-replay window (bit-exact with rtl/flexheg/auth_replay_window.sv and flexheg_fw::replay)
# ---------------------------------------------------------------------------------------------------


@dataclass
class ReplayWindow:
    width: int = REPLAY_WINDOW_BITS
    hwm: int = 0
    seen: int = 0  # bit i = ID (hwm - i) accepted
    _mask: int = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if self.width < 2 or self.width > 64 or self.width & (self.width - 1):
            raise LeaseError("replay window must be a power of two in [2, 64]")
        self._mask = (1 << self.width) - 1

    def fresh(self, auth_id: int) -> bool:
        if auth_id == 0:
            return False
        if auth_id > self.hwm:
            return True
        distance = self.hwm - auth_id
        return distance < self.width and not (self.seen >> distance) & 1

    def commit(self, auth_id: int) -> bool:
        """Record ``auth_id`` if fresh; return whether it was accepted."""
        if not self.fresh(auth_id):
            return False
        if auth_id > self.hwm:
            shift = auth_id - self.hwm
            self.seen = 1 if shift >= self.width else ((self.seen << shift) | 1) & self._mask
            self.hwm = auth_id
        else:
            self.seen |= 1 << (self.hwm - auth_id)
        return True

    def load_floor(self, floor: int) -> None:
        """Raise the high-water mark to ``floor`` and mark the whole window used.

        Used right after a gate reset (empty window), where every ID <= floor becomes unacceptable; a floor at
        or below the current high-water mark has no effect (the mark never decreases). The gate honours the
        floor only in KEYLOAD, i.e. only on an empty window.
        """
        if floor > self.hwm:
            self.hwm = floor
            self.seen = self._mask


__all__ = [
    "ACG1",
    "ACL1",
    "CTX_LEASE",
    "CTX_RECEIPT",
    "CTX_SUSPEND",
    "RCP1",
    "SUS1",
    "Lease",
    "LeaseAuthority",
    "LeaseError",
    "Receipt",
    "ReceiptDelta",
    "ReplayWindow",
    "SuspensionOrder",
    "WorkloadClass",
    "device_id_of",
    "gate_key",
    "gate_message",
    "is_capabilities_class",
    "is_internal_class",
    "mask_of",
    "open_gate_message",
    "receipt_delta",
    "receipt_tag",
    "receipt_tag_ok",
    "sign_quorum",
    "telemetry_key",
    "verify_lease",
    "verify_receipt_signature",
    "verify_suspension",
]
