"""PAI Supplement D deployment-lag checkpoint gate (authority side), mirrored bit-for-bit by the silicon.

Lag designs (Supplement D): *uniform* — young models in cold storage, no internal or external deployment;
*internal* — no internal deployment of young models (external allowed); *internal with safety carve-out* —
no internal deployment except AI safety research. A checkpoint is "young" until ``lag`` has passed since it
was **registered with the auditor at creation** (the auditor's signature fixes the creation time, so a model
cannot be backdated). Unregistered checkpoints are never eligible (fail-closed).

The authority picks the newest eligible checkpoint and writes its digest into the lease
(``cleared_ckpt_digest``); the chip then enforces ``lag_allows`` per workload class in hardware
(``cycle_lease_core`` ``ckpt_ok``). ``lag_allows`` here is the reference for that rule.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.annexc.lease import is_internal_class
from hwgov.annexc.schema import LagPolicy, WorkloadClass
from hwgov.wire import sign, verify

CTX_CHECKPOINT = b"HWGOV-CHECKPOINT-REGISTER-v1"


class LagError(ValueError):
    """Bad or unauthenticated checkpoint registration."""


@dataclass(frozen=True)
class CheckpointRecord:
    digest: bytes
    created_at: int
    parent: bytes  # 32 zero bytes for a model trained from scratch

    def body(self) -> bytes:
        return self.digest + struct.pack(">Q", self.created_at) + self.parent


def register_checkpoint(auditor: Ed25519PrivateKey, record: CheckpointRecord) -> bytes:
    if len(record.digest) != 32 or len(record.parent) != 32:
        raise LagError("digests are 32 bytes")
    return sign(auditor, CTX_CHECKPOINT, record.body())


class CheckpointRegistry:
    def __init__(self, auditor_public: bytes) -> None:
        self.auditor_public = auditor_public
        self.records: dict[bytes, CheckpointRecord] = {}
        self._last_time = 0

    def add(self, record: CheckpointRecord, signature: bytes) -> None:
        if not verify(self.auditor_public, CTX_CHECKPOINT, record.body(), signature):
            raise LagError("checkpoint registration not signed by the auditor")
        if record.digest in self.records:
            raise LagError("checkpoint already registered")
        if record.created_at < self._last_time:
            raise LagError("registrations must be in creation order (no backdating)")
        if record.parent != bytes(32):
            parent = self.records.get(record.parent)
            if parent is None or parent.created_at > record.created_at:
                raise LagError("parent checkpoint unknown or younger than its child")
        self.records[record.digest] = record
        self._last_time = record.created_at

    def eligible(self, digest: bytes, now: int, lag_seconds: int) -> bool:
        record = self.records.get(digest)
        return record is not None and now - record.created_at >= lag_seconds

    def cleared_checkpoint(self, now: int, lag_seconds: int) -> bytes | None:
        """Newest registered checkpoint that is at least ``lag`` old (the digest a lease clears)."""
        candidates = [r for r in self.records.values() if now - r.created_at >= lag_seconds]
        if not candidates:
            return None
        return max(candidates, key=lambda r: (r.created_at, r.digest)).digest


def lag_allows(policy: LagPolicy, workload_class: int, workload_ckpt: bytes, cleared_ckpt: bytes) -> bool:
    """Reference for the silicon rule: may a workload of this class run this checkpoint under the lease?
    An out-of-range policy code raises (the silicon rejects such leases as non-canonical)."""
    policy = LagPolicy(policy)
    match = workload_ckpt == cleared_ckpt
    if policy == LagPolicy.NONE:
        return True
    if policy == LagPolicy.UNIFORM_LAG:
        return match
    internal = is_internal_class(workload_class)
    if policy == LagPolicy.INTERNAL_LAG:
        return not internal or match
    # INTERNAL_LAG_SAFETY_CARVEOUT: internal safety research may run the young checkpoint.
    return not internal or workload_class == WorkloadClass.NON_CAP_SAFETY_RND or match
