"""FLI Annex B.2 digital perimeter between a prover data center and an Agency-owned neutral verifier.

Annex B.2 (printed p. 24; commentary pp. 70-71): every verified data center has a digital perimeter that stops
data entering or leaving unnoticed by both sides; provers make cryptographic commitments inside the
perimeter; the Agency commits to its verification computations and publishes results without revealing prover
data; the commentary names air-gapping, specialised hardware verifying all network traffic, and gateways that
enforce encryption on every input and output. This module is the protocol layer of that design:

* **Gateways** on both sides run an authenticated X25519 handshake (each ephemeral key signed by the gateway's
  registered Ed25519 identity), derive one AES-256-GCM key per direction with HKDF-SHA256, and frame every
  crossing as ``PRM1 || dir || seq || len || ciphertext``. Frames must arrive in exact sequence (drops,
  replays and reordering are detected) and every gateway enforces a per-period byte budget on what it sends.
* **Meters**: each gateway counts frames and bytes per direction and keeps a SHA-256 transcript chain over the
  exact wire bytes; a **passive tap** (the "specialised hardware" on the wire) does the same without keys.
  Signed meter readings from the prover gateway, the verifier gateway and the tap are reconciled three ways:
  any traffic that one of them did not see — injected, dropped, or bypassing a gateway — is a finding.
* **Commitments**: the prover signs Merkle roots (RFC 6962) of its dataset, code and weight shards;
  spot-checked leaves cross the perimeter (metered) with inclusion proofs; the neutral verifier signs a result
  statement binding the program digest, the prover commitment and the verdict — publishable without prover
  data.

The physical perimeter (air gap, tamper-evident racks, the tap hardware itself) is outside software and is
listed in FOUNDRY_AND_LAB_HANDOFF.md.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from enum import IntEnum

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from hwgov.perimeter.merkle import inclusion_proof, merkle_root, verify_inclusion
from hwgov.wire import public_bytes, sign, verify

FRAME_MAGIC = b"PRM1"
HEADER = struct.Struct(">4sBQI")  # magic, direction, sequence, ciphertext length
CTX_HANDSHAKE = b"HWGOV-PERIMETER-HANDSHAKE-v1"
CTX_METER = b"HWGOV-PERIMETER-METER-v1"
CTX_PROVER_COMMIT = b"HWGOV-PERIMETER-PROVER-COMMIT-v1"
CTX_VERIFIER_RESULT = b"HWGOV-PERIMETER-VERIFIER-RESULT-v1"
MAX_FRAME_PLAINTEXT = 1 << 20


class PerimeterError(ValueError):
    """A frame, handshake, commitment or meter reading failed verification."""


class Direction(IntEnum):
    PROVER_TO_VERIFIER = 0
    VERIFIER_TO_PROVER = 1


class Side(IntEnum):
    PROVER = 0
    VERIFIER = 1

    @property
    def outbound(self) -> Direction:
        return Direction.PROVER_TO_VERIFIER if self == Side.PROVER else Direction.VERIFIER_TO_PROVER

    @property
    def inbound(self) -> Direction:
        return Direction.VERIFIER_TO_PROVER if self == Side.PROVER else Direction.PROVER_TO_VERIFIER


# ---------------------------------------------------------------------------------------------------
# Meters
# ---------------------------------------------------------------------------------------------------


@dataclass
class DirectionMeter:
    frames: int = 0
    nbytes: int = 0
    transcript: bytes = field(default_factory=lambda: hashlib.sha256(b"HWGOV-PERIMETER-TRANSCRIPT").digest())

    def observe(self, frame: bytes) -> None:
        self.frames += 1
        self.nbytes += len(frame)
        self.transcript = hashlib.sha256(self.transcript + frame).digest()

    def encode(self) -> bytes:
        return struct.pack(">QQ", self.frames, self.nbytes) + self.transcript


@dataclass(frozen=True)
class MeterReading:
    observer: str  # "prover", "verifier" or "tap"
    session_id: bytes
    period: int
    p2v: bytes  # DirectionMeter.encode()
    v2p: bytes
    signature: bytes

    def body(self) -> bytes:
        name = self.observer.encode()
        return (
            bytes([len(name)]) + name + self.session_id + struct.pack(">Q", self.period) + self.p2v + self.v2p
        )

    def direction(self, d: Direction) -> tuple[int, int, bytes]:
        raw = self.p2v if d == Direction.PROVER_TO_VERIFIER else self.v2p
        frames, nbytes = struct.unpack(">QQ", raw[:16])
        return frames, nbytes, raw[16:]


def _reading(
    observer: str,
    session_id: bytes,
    period: int,
    meters: dict[Direction, DirectionMeter],
    key: Ed25519PrivateKey,
) -> MeterReading:
    p2v, v2p = meters[Direction.PROVER_TO_VERIFIER], meters[Direction.VERIFIER_TO_PROVER]
    unsigned = MeterReading(observer, session_id, period, p2v.encode(), v2p.encode(), b"")
    return MeterReading(
        observer, session_id, period, unsigned.p2v, unsigned.v2p, sign(key, CTX_METER, unsigned.body())
    )


# ---------------------------------------------------------------------------------------------------
# Gateways
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class HandshakeMessage:
    side: Side
    session_id: bytes
    ephemeral_public: bytes
    signature: bytes

    def body(self) -> bytes:
        return bytes([self.side]) + self.session_id + self.ephemeral_public


class Gateway:
    """One side's perimeter gateway: the only path for data across the perimeter."""

    def __init__(
        self,
        side: Side,
        identity: Ed25519PrivateKey,
        peer_identity: bytes,
        session_id: bytes,
        egress_budget_bytes: int,
    ) -> None:
        if len(session_id) != 16:
            raise PerimeterError("session id is 16 bytes")
        self.side = side
        self.identity = identity
        self.peer_identity = peer_identity
        self.session_id = session_id
        self.egress_budget = egress_budget_bytes
        self._ephemeral = X25519PrivateKey.generate()
        self._keys: dict[Direction, AESGCM] = {}
        self._send_seq = 0
        self._recv_seq = 0
        self.period = 0
        self.egress_used = 0
        self.violations: list[str] = []
        self.meters = {d: DirectionMeter() for d in Direction}

    def hello(self) -> HandshakeMessage:
        eph = self._ephemeral.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        unsigned = HandshakeMessage(self.side, self.session_id, eph, b"")
        return HandshakeMessage(
            self.side, self.session_id, eph, sign(self.identity, CTX_HANDSHAKE, unsigned.body())
        )

    def accept(self, peer: HandshakeMessage) -> None:
        if peer.side == self.side or peer.session_id != self.session_id:
            raise PerimeterError("handshake from the wrong side or session")
        if not verify(self.peer_identity, CTX_HANDSHAKE, peer.body(), peer.signature):
            raise PerimeterError("handshake not signed by the registered peer gateway")
        shared = self._ephemeral.exchange(X25519PublicKey.from_public_bytes(peer.ephemeral_public))
        for d in Direction:
            key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=self.session_id,
                info=b"HWGOV-PERIMETER-v1/" + bytes([d]),
            ).derive(shared)
            self._keys[d] = AESGCM(key)

    def new_period(self) -> None:
        self.period += 1
        self.egress_used = 0

    @staticmethod
    def _nonce(d: Direction, seq: int) -> bytes:
        return bytes([d]) + b"\x00\x00\x00" + struct.pack(">Q", seq)

    def send(self, plaintext: bytes) -> bytes:
        d = self.side.outbound
        if d not in self._keys:
            raise PerimeterError("no session keys (handshake incomplete)")
        if len(plaintext) > MAX_FRAME_PLAINTEXT:
            raise PerimeterError("frame too large")
        frame_len = HEADER.size + len(plaintext) + 16
        if self.egress_used + frame_len > self.egress_budget:
            raise PerimeterError("egress byte budget for this period exhausted")
        header = HEADER.pack(FRAME_MAGIC, d, self._send_seq, len(plaintext) + 16)
        frame = header + self._keys[d].encrypt(self._nonce(d, self._send_seq), plaintext, header)
        self._send_seq += 1
        self.egress_used += len(frame)
        self.meters[d].observe(frame)
        return frame

    def receive(self, frame: bytes) -> bytes:
        d = self.side.inbound
        if d not in self._keys:
            raise PerimeterError("no session keys (handshake incomplete)")
        if len(frame) < HEADER.size:
            self.violations.append("runt frame")
            raise PerimeterError("runt frame")
        magic, direction, seq, length = HEADER.unpack(frame[: HEADER.size])
        if magic != FRAME_MAGIC or direction != d or length != len(frame) - HEADER.size:
            self.violations.append("malformed frame")
            raise PerimeterError("malformed frame")
        if seq != self._recv_seq:
            self.violations.append(f"sequence {seq} != expected {self._recv_seq} (drop, replay or reorder)")
            raise PerimeterError("out-of-sequence frame")
        try:
            plaintext = self._keys[d].decrypt(self._nonce(d, seq), frame[HEADER.size :], frame[: HEADER.size])
        except InvalidTag as exc:
            self.violations.append(f"frame {seq} failed authentication")
            raise PerimeterError("frame failed authentication") from exc
        self._recv_seq += 1
        self.meters[d].observe(frame)
        return plaintext

    def reading(self) -> MeterReading:
        name = "prover" if self.side == Side.PROVER else "verifier"
        return _reading(name, self.session_id, self.period, self.meters, self.identity)


class WireTap:
    """Passive metering hardware on the perimeter link: sees every frame, holds no keys."""

    def __init__(self, identity: Ed25519PrivateKey, session_id: bytes) -> None:
        self.identity = identity
        self.session_id = session_id
        self.period = 0
        self.meters = {d: DirectionMeter() for d in Direction}

    def observe(self, frame: bytes) -> None:
        if len(frame) < HEADER.size or frame[:4] != FRAME_MAGIC or frame[4] not in (0, 1):
            self.meters[Direction.PROVER_TO_VERIFIER].observe(frame)  # unknown traffic is still metered
            return
        self.meters[Direction(frame[4])].observe(frame)

    def new_period(self) -> None:
        self.period += 1

    def reading(self) -> MeterReading:
        return _reading("tap", self.session_id, self.period, self.meters, self.identity)


def reconcile(readings: dict[str, MeterReading], keys: dict[str, bytes]) -> list[str]:
    """Three-way reconciliation; an empty list means every byte was seen identically by all observers."""
    findings = []
    for name in ("prover", "verifier", "tap"):
        r = readings.get(name)
        if r is None:
            findings.append(f"missing {name} meter reading")
        elif r.observer != name or not verify(keys[name], CTX_METER, r.body(), r.signature):
            findings.append(f"{name} meter reading not signed by the registered {name} key")
    if findings:
        return findings
    sessions = {(r.session_id, r.period) for r in readings.values()}
    if len(sessions) != 1:
        return ["meter readings refer to different sessions or periods"]
    for d in Direction:
        views = {name: readings[name].direction(d) for name in ("prover", "verifier", "tap")}
        if len(set(views.values())) != 1:
            detail = ", ".join(f"{n}: {v[0]} frames / {v[1]} B" for n, v in views.items())
            findings.append(
                f"{d.name}: observers disagree ({detail}) — traffic crossed the perimeter unnoticed"
            )
    return findings


# ---------------------------------------------------------------------------------------------------
# Commitments and published verification results
# ---------------------------------------------------------------------------------------------------


SHARDS = ("dataset", "code", "checkpoint")


@dataclass(frozen=True)
class ShardCommitment:
    root: bytes
    leaves: int


@dataclass(frozen=True)
class ProverCommitment:
    """Merkle roots of the prover's training data, training code and model weights, signed inside the
    perimeter before any verification computation runs."""

    prover_id: bytes
    epoch: int
    shards: tuple[ShardCommitment, ...]  # in SHARDS order

    def body(self) -> bytes:
        if len(self.shards) != len(SHARDS):
            raise PerimeterError("a prover commitment covers dataset, code and checkpoint")
        out = self.prover_id + struct.pack(">Q", self.epoch)
        for shard in self.shards:
            out += shard.root + struct.pack(">Q", shard.leaves)
        return out

    def shard(self, name: str) -> ShardCommitment:
        return self.shards[SHARDS.index(name)]

    def digest(self) -> bytes:
        return hashlib.sha256(CTX_PROVER_COMMIT + self.body()).digest()


def commit_prover(
    key: Ed25519PrivateKey, epoch: int, *, dataset: list[bytes], code: list[bytes], checkpoint: list[bytes]
) -> tuple[ProverCommitment, bytes]:
    shards = tuple(
        ShardCommitment(merkle_root(leaves), len(leaves)) for leaves in (dataset, code, checkpoint)
    )
    commitment = ProverCommitment(hashlib.sha256(public_bytes(key)).digest()[:16], epoch, shards)
    return commitment, sign(key, CTX_PROVER_COMMIT, commitment.body())


@dataclass(frozen=True)
class SpotCheck:
    """A committed leaf revealed to the verifier (it crosses the perimeter through the gateways)."""

    shard: str  # one of SHARDS
    index: int
    leaf: bytes
    proof: tuple[bytes, ...]

    def encode(self) -> bytes:
        head = struct.pack(">BQII", SHARDS.index(self.shard), self.index, len(self.leaf), len(self.proof))
        return head + self.leaf + b"".join(self.proof)

    @classmethod
    def decode(cls, data: bytes) -> SpotCheck:
        size = struct.calcsize(">BQII")
        if len(data) < size:
            raise PerimeterError("truncated spot check")
        shard, index, leaf_len, nproof = struct.unpack(">BQII", data[:size])
        if len(data) != size + leaf_len + 32 * nproof or shard >= len(SHARDS):
            raise PerimeterError("malformed spot check")
        leaf = data[size : size + leaf_len]
        proof = tuple(data[size + leaf_len + 32 * i : size + leaf_len + 32 * (i + 1)] for i in range(nproof))
        return cls(SHARDS[shard], index, leaf, proof)


def open_leaf(shard: str, leaves: list[bytes], index: int) -> SpotCheck:
    return SpotCheck(shard, index, leaves[index], tuple(inclusion_proof(leaves, index)))


def check_spot(commitment: ProverCommitment, spot: SpotCheck) -> bool:
    if spot.shard not in SHARDS:
        return False
    committed = commitment.shard(spot.shard)
    return verify_inclusion(committed.root, spot.leaf, spot.index, committed.leaves, spot.proof)


@dataclass(frozen=True)
class VerificationResult:
    """The neutral verifier's publishable statement: what was run, on which commitment, with what verdict."""

    program_digest: bytes
    commitment_digest: bytes
    result_digest: bytes
    verdict: int  # 1 = compliant, 0 = non-compliant
    epoch: int

    def body(self) -> bytes:
        return (
            self.program_digest
            + self.commitment_digest
            + self.result_digest
            + struct.pack(">BQ", self.verdict, self.epoch)
        )


def publish_result(key: Ed25519PrivateKey, result: VerificationResult) -> bytes:
    return sign(key, CTX_VERIFIER_RESULT, result.body())


def verify_result(
    public_key: bytes, result: VerificationResult, signature: bytes, commitment: ProverCommitment
) -> bool:
    return result.commitment_digest == commitment.digest() and verify(
        public_key, CTX_VERIFIER_RESULT, result.body(), signature
    )


def verify_prover_commitment(public_key: bytes, commitment: ProverCommitment, signature: bytes) -> bool:
    return commitment.prover_id == hashlib.sha256(public_key).digest()[:16] and verify(
        public_key, CTX_PROVER_COMMIT, commitment.body(), signature
    )
