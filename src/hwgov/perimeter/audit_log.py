"""Auditor-managed, hash-chained, append-only log with signed checkpoints (Extension B).

The log is held by the auditor (or the neutral verifier), not by the audited company. Every entry commits to
its predecessor (``entry_hash = SHA-256(ctx || seq || prev || time || kind || payload digest)``); the auditor
periodically signs a checkpoint ``(size, head hash, RFC 6962 Merkle root of all entry hashes)``. A relying
party holding any signed checkpoint can detect: edited or deleted entries (chain break), truncation (a
checkpoint larger than the log), reordering (sequence numbers), forks (two valid checkpoints of the same size
with different heads — evidence of equivocation by the log holder), and can check a single entry's inclusion
with a Merkle proof without downloading the log.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.perimeter.merkle import inclusion_proof, merkle_root, verify_inclusion
from hwgov.wire import sign, verify

CTX_ENTRY = b"HWGOV-AUDITLOG-ENTRY-v1"
CTX_CHECKPOINT = b"HWGOV-AUDITLOG-CHECKPOINT-v1"
GENESIS = hashlib.sha256(b"HWGOV-AUDITLOG-GENESIS-v1").digest()


@dataclass(frozen=True)
class Entry:
    seq: int
    prev: bytes
    time: int
    kind: str
    payload_digest: bytes

    def hash(self) -> bytes:
        kind = self.kind.encode()
        return hashlib.sha256(
            CTX_ENTRY
            + struct.pack(">Q", self.seq)
            + self.prev
            + struct.pack(">QB", self.time, len(kind))
            + kind
            + self.payload_digest
        ).digest()


@dataclass(frozen=True)
class Checkpoint:
    size: int
    head: bytes
    root: bytes
    signature: bytes

    def body(self) -> bytes:
        return struct.pack(">Q", self.size) + self.head + self.root


class AuditLog:
    """The auditor's log. ``append`` returns the new entry; ``checkpoint`` signs the current state."""

    def __init__(self, auditor_key: Ed25519PrivateKey) -> None:
        self._key = auditor_key
        self.entries: list[Entry] = []

    @property
    def head(self) -> bytes:
        return self.entries[-1].hash() if self.entries else GENESIS

    def append(self, time: int, kind: str, payload: bytes) -> Entry:
        if self.entries and time < self.entries[-1].time:
            raise ValueError("log time must not go backwards")
        if not 0 < len(kind.encode()) < 256:
            raise ValueError("entry kind must be 1-255 bytes")
        entry = Entry(len(self.entries), self.head, time, kind, hashlib.sha256(payload).digest())
        self.entries.append(entry)
        return entry

    def checkpoint(self) -> Checkpoint:
        unsigned = Checkpoint(
            len(self.entries), self.head, merkle_root([e.hash() for e in self.entries]), b""
        )
        return Checkpoint(
            unsigned.size, unsigned.head, unsigned.root, sign(self._key, CTX_CHECKPOINT, unsigned.body())
        )

    def prove(self, seq: int, size: int | None = None) -> list[bytes]:
        hashes = [e.hash() for e in self.entries[: size if size is not None else len(self.entries)]]
        return inclusion_proof(hashes, seq)


def verify_checkpoint(public_key: bytes, cp: Checkpoint) -> bool:
    return verify(public_key, CTX_CHECKPOINT, cp.body(), cp.signature)


def verify_log(entries: list[Entry], checkpoints: list[Checkpoint], public_key: bytes) -> list[str]:
    """Full check of a log copy against signed checkpoints; returns findings (empty = consistent)."""
    findings = []
    prev = GENESIS
    hashes = []
    for i, entry in enumerate(entries):
        if entry.seq != i:
            findings.append(f"entry {i}: sequence number {entry.seq} (reordered or deleted entries)")
        if entry.prev != prev:
            findings.append(f"entry {i}: does not chain to its predecessor (edited or deleted entries)")
        if i and entry.time < entries[i - 1].time:
            findings.append(f"entry {i}: time goes backwards")
        prev = entry.hash()
        hashes.append(prev)
    by_size: dict[int, bytes] = {}
    for cp in checkpoints:
        if not verify_checkpoint(public_key, cp):
            findings.append(f"checkpoint {cp.size}: bad auditor signature")
            continue
        if cp.size in by_size and by_size[cp.size] != cp.head:
            findings.append(f"checkpoint {cp.size}: two signed heads for the same size (fork / equivocation)")
        by_size[cp.size] = cp.head
        if cp.size > len(entries):
            findings.append(f"checkpoint {cp.size}: log truncated to {len(entries)} entries")
            continue
        head = hashes[cp.size - 1] if cp.size else GENESIS
        if head != cp.head or merkle_root(hashes[: cp.size]) != cp.root:
            findings.append(f"checkpoint {cp.size}: log content differs from the signed checkpoint")
    return findings


def verify_entry_inclusion(cp: Checkpoint, entry: Entry, proof: list[bytes], public_key: bytes) -> bool:
    return verify_checkpoint(public_key, cp) and verify_inclusion(
        cp.root, entry.hash(), entry.seq, cp.size, proof
    )
