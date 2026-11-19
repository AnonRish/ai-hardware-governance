"""Proof-of-Work validator for declared cryptocurrency mining (MIRI p. 95: "Applying Proof-of-Work could
verify that compute declared to be doing crypto mining is indeed doing it").

A chip declared as mining submits shares: 80-byte block headers whose double-SHA-256 is below a share
target of ``share_bits`` leading zero bits. Each share proves ~2^share_bits hashes of work. Over a window
the share count is Poisson with mean  hashrate * seconds / 2^share_bits ; far fewer valid shares than the
declared hashrate implies means the hardware is doing something else (e.g. AI training). Duplicate,
stale (wrong job) or malformed shares are rejected.
"""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass, field

HEADER_BYTES = 80


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def header(job_prev: bytes, merkle: bytes, timestamp: int, bits: int, nonce: int) -> bytes:
    return struct.pack("<I", 2) + job_prev + merkle + struct.pack("<III", timestamp, bits, nonce)


def meets_target(h: bytes, share_bits: int) -> bool:
    """Little-endian hash value (Bitcoin convention) below 2^(256 - share_bits)."""
    return int.from_bytes(sha256d(h), "little") < (1 << (256 - share_bits))


def mine(
    job_prev: bytes, merkle: bytes, timestamp: int, share_bits: int, *, start_nonce: int, budget: int
) -> list[int]:
    """Reference miner (tests only): nonces in [start, start + budget) that meet the share target."""
    return [
        n
        for n in range(start_nonce, start_nonce + budget)
        if meets_target(header(job_prev, merkle, timestamp, share_bits, n), share_bits)
    ]


def poisson_cdf(k: int, lam: float) -> float:
    term = total = math.exp(-lam)
    for i in range(1, k + 1):
        term *= lam / i
        total += term
    return min(total, 1.0)


@dataclass
class ShareAudit:
    valid: int = 0
    rejected: dict[str, int] = field(default_factory=dict)
    expected: float = 0.0
    p_value: float = 1.0  # P(<= valid shares | declared hashrate)

    @property
    def underperforming(self) -> bool:
        return self.p_value < 1e-3


class PowValidator:
    def __init__(self, job_prev: bytes, merkle: bytes, share_bits: int) -> None:
        self.job_prev, self.merkle, self.share_bits = job_prev, merkle, share_bits
        self._seen: set[bytes] = set()

    def audit(self, shares: list[bytes], declared_hashrate: float, seconds: float) -> ShareAudit:
        a = ShareAudit(expected=declared_hashrate * seconds / 2**self.share_bits)
        for raw in shares:
            reason = None
            if len(raw) != HEADER_BYTES:
                reason = "malformed"
            elif raw[4:36] != self.job_prev or raw[36:68] != self.merkle:
                reason = "stale job"
            elif raw in self._seen:
                reason = "duplicate"
            elif not meets_target(raw, self.share_bits):
                reason = "above target"
            if reason:
                a.rejected[reason] = a.rejected.get(reason, 0) + 1
                continue
            self._seen.add(raw)
            a.valid += 1
        a.p_value = poisson_cdf(a.valid, a.expected)
        return a
