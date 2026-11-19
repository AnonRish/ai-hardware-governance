"""Secure recomputation verifier (HP §3.3.3; A40 fn. 28; MIRI pp. 26, 33, 47, 110).

The enclave holds the only decryption key besides the serving cluster (modelled TEE: key sealing and
attestation of the enclave itself are assumptions in THREAT_MODEL_AND_ASSUMPTIONS.md). For each tap entry
selected by the epoch beacon it decrypts the request and response, re-executes the approved model by
weight hash, and publishes a signed verdict that contains only digests — never the prompt or output — so
treaty operators learn "match / mismatch" and nothing about user data. Each audit epoch's beacon round is
bound to the already-published tap head (so every beacon commitment provably postdates the traffic it
selects from), and every verdict is bound to that epoch (so verdicts cannot be replayed across epochs).

Comparison modes: ``exact`` for the deterministic integer AWIC model; ``tolerance`` (``atol``/``rtol`` on
logits) for floating-point reference runtimes whose results are not bit-reproducible across hardware.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from enum import Enum

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from hwgov.awic.model import AwicGoldenModel
from hwgov.beacon import BeaconRound
from hwgov.router.gateway import ENCLAVE_ID, NetworkTap, TapEntry
from hwgov.router.sealing import SealingError, open_sealed, x25519_public
from hwgov.wire import public_bytes, sign

CTX_VERDICT = b"HWGOV-RECOMPUTE-VERDICT-v1"


def epoch_round_id(tap_head: bytes) -> bytes:
    """Beacon round id of the audit epoch that samples a tap whose chain head is ``tap_head``."""
    return hashlib.sha256(b"HWGOV-AUDIT-EPOCH-v1" + tap_head).digest()


class Verdict(Enum):
    MATCH = 0
    MISMATCH = 1
    UNKNOWN_MODEL = 2
    DECRYPT_FAIL = 3


@dataclass(frozen=True)
class SignedVerdict:
    epoch: bytes  # audit-epoch beacon round id
    request_id: bytes
    commitment: bytes
    verdict: Verdict
    signature: bytes

    def body(self) -> bytes:
        return self.epoch + self.request_id + self.commitment + struct.pack(">B", self.verdict.value)


@dataclass
class EpochAudit:
    epoch: bytes
    sampled: int
    verdicts: list[SignedVerdict] = field(default_factory=list)
    chain_intact: bool = True

    @property
    def violations(self) -> list[SignedVerdict]:
        return [v for v in self.verdicts if v.verdict is not Verdict.MATCH]


def logits_close(a: list[float], b: list[float], atol: float, rtol: float) -> bool:
    """Bounded-tolerance comparison for non-bit-reproducible runtimes."""
    return len(a) == len(b) and all(abs(x - y) <= atol + rtol * abs(y) for x, y in zip(a, b, strict=True))


class RecomputeEnclave:
    """Re-executes sampled requests on approved weights; publishes digest-only signed verdicts."""

    def __init__(self, approved: dict[bytes, AwicGoldenModel]) -> None:
        self._kem = X25519PrivateKey.generate()
        self._signer = Ed25519PrivateKey.generate()
        self.approved = approved

    @property
    def public_key(self) -> bytes:
        return x25519_public(self._kem)

    @property
    def verdict_key(self) -> bytes:
        return public_bytes(self._signer)

    def check(self, entry: TapEntry, *, epoch: bytes) -> SignedVerdict:
        request, response = entry.request, entry.response
        verdict: Verdict
        model = self.approved.get(request.model_id)
        if model is None:
            verdict = Verdict.UNKNOWN_MODEL
        else:
            try:
                prompt = list(open_sealed(request.sealed, request.aad, ENCLAVE_ID, self._kem))
                output = list(open_sealed(response.sealed, response.aad, ENCLAVE_ID, self._kem))
            except SealingError:
                verdict = Verdict.DECRYPT_FAIL
            else:
                expected = model.run(prompt)[: request.max_output_len]
                verdict = Verdict.MATCH if output == expected else Verdict.MISMATCH
        unsigned = SignedVerdict(epoch, request.request_id, entry.commitment, verdict, b"")
        return SignedVerdict(
            epoch,
            request.request_id,
            entry.commitment,
            verdict,
            sign(self._signer, CTX_VERDICT, unsigned.body()),
        )

    def audit_epoch(self, tap: NetworkTap, beacon_round: BeaconRound, rate: float) -> EpochAudit:
        """Sample with a completed beacon round that is bound to the tap head; sign epoch-bound verdicts."""
        if beacon_round.round_id != epoch_round_id(tap.head):
            raise ValueError("beacon round is not bound to this tap head: its commitments may predate it")
        epoch = beacon_round.round_id
        sampled = tap.sample(beacon_round.output(), rate)
        audit = EpochAudit(epoch, len(sampled), chain_intact=tap.verify_chain())
        audit.verdicts = [self.check(entry, epoch=epoch) for entry in sampled]
        return audit


def verdict_digest(verdicts: list[SignedVerdict]) -> bytes:
    """Digest of an epoch's published verdicts (what treaty operators archive)."""
    return hashlib.sha256(b"".join(v.body() + v.signature for v in verdicts)).digest()
