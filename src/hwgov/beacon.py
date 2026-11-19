"""Multi-party commit-reveal randomness beacon (non-gameable sampling seeds, certified training seeds).

Protocol for one round:
  1. every party picks a secret and publishes ``commit = SHA-256("hwgov-beacon-commit" || round || party ||
     secret)``; the commit phase is then closed;
  2. every party reveals its secret; each reveal must open its commitment;
  3. the output is ``SHA-256("hwgov-beacon-output" || round || (party || secret) for all parties, sorted)``.

Because all commitments are fixed before any secret is revealed, no party — including a datacenter operator
participating in the beacon — can choose its secret as a function of the others', so the output is
unpredictable to everyone as long as one party is honest. The only remaining manipulation is refusing to
reveal; that aborts the round and is attributable (``BeaconIncompleteError.withholders``).
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field


class BeaconError(ValueError):
    """Protocol violation."""


class BeaconIncompleteError(BeaconError):
    """Some parties have not revealed; they are named so the abort is attributable."""

    def __init__(self, withholders: list[str]) -> None:
        super().__init__(f"parties withheld reveals: {withholders}")
        self.withholders = withholders


def commitment(round_id: bytes, party: str, secret: bytes) -> bytes:
    if len(secret) < 16:
        raise BeaconError("beacon secrets must carry at least 128 bits")
    return hashlib.sha256(b"hwgov-beacon-commit" + round_id + party.encode() + b"\x00" + secret).digest()


@dataclass
class BeaconRound:
    """One commit-reveal round among a fixed set of parties."""

    round_id: bytes
    parties: tuple[str, ...]
    commits: dict[str, bytes] = field(default_factory=dict)
    reveals: dict[str, bytes] = field(default_factory=dict)
    commit_phase_open: bool = True

    def add_commitment(self, party: str, digest: bytes) -> None:
        if not self.commit_phase_open:
            raise BeaconError("commit phase is closed")
        if party not in self.parties:
            raise BeaconError(f"unknown party {party}")
        if party in self.commits:
            raise BeaconError(f"{party} already committed")
        self.commits[party] = digest

    def close_commitments(self) -> None:
        missing = [p for p in self.parties if p not in self.commits]
        if missing:
            raise BeaconIncompleteError(missing)
        self.commit_phase_open = False

    def reveal(self, party: str, secret: bytes) -> None:
        if self.commit_phase_open:
            raise BeaconError("reveals are only accepted after the commit phase closes")
        expected = self.commits.get(party)
        if expected is None or not hmac.compare_digest(expected, commitment(self.round_id, party, secret)):
            raise BeaconError(f"reveal from {party} does not open its commitment")
        self.reveals[party] = secret

    def output(self) -> bytes:
        withholders = [p for p in self.parties if p not in self.reveals]
        if withholders:
            raise BeaconIncompleteError(withholders)
        material = b"".join(p.encode() + b"\x00" + self.reveals[p] for p in sorted(self.parties))
        return hashlib.sha256(b"hwgov-beacon-output" + self.round_id + material).digest()


def conduct_round(round_id: bytes, secrets: dict[str, bytes]) -> BeaconRound:
    """Run a complete honest round and return it (commitments and reveals stay checkable)."""
    rnd = BeaconRound(round_id, tuple(sorted(secrets)))
    for party, secret in secrets.items():
        rnd.add_commitment(party, commitment(round_id, party, secret))
    rnd.close_commitments()
    for party, secret in secrets.items():
        rnd.reveal(party, secret)
    return rnd


def run_round(round_id: bytes, secrets: dict[str, bytes]) -> bytes:
    """Convenience: the output of a complete honest round (used by simulations and tests)."""
    return conduct_round(round_id, secrets).output()


def hmac_drbg_bytes(seed: bytes, label: bytes, length: int) -> bytes:
    """Deterministic byte stream from a beacon output (HMAC-SHA256 in counter mode, SP 800-108 style)."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hmac.new(seed, label + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        counter += 1
    return bytes(out[:length])


def selected(beacon: bytes, item_commitment: bytes, rate: float) -> bool:
    """Deterministic, beacon-keyed Bernoulli(rate) selection of one committed item."""
    if not 0.0 <= rate <= 1.0:
        raise ValueError("rate must be in [0, 1]")
    value = int.from_bytes(hmac.new(beacon, item_commitment, hashlib.sha256).digest(), "big")
    return value < int(rate * (1 << 256))
