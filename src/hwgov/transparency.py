"""R&D transparency-boundary exporter (A40 p. 10 "Datacenter verification architecture": R&D datacenters ->
secure boundary -> 1 MB/s -> public transparent database; Principle 2, "Total Research Transparency").

Every byte that leaves an R&D datacenter's secure boundary goes through this exporter and is published.
The cap does two jobs at once: it carries research records (configs, code, logs, evaluation results) to
the public database, and it bounds weight exfiltration — 812 GB takes at least 9.4 days at 1 MB/s, and
every exported byte is public.

* Records are queued; batches are emitted only when a byte token bucket (``rate`` <= 1,000,000 B/s,
  depth ``burst``) covers the batch's full wire size (header + records + signature).
* Batches are hash-chained and Ed25519-signed by the boundary key (context ``HWGOV-TRANSPARENCY-BATCH-v1``).
* Back-pressure: when the backlog would exceed ``max_backlog`` the record is refused, counted as a
  violation and the refused byte count is published in the next signed batch header — attempts to push
  more than the cap are therefore themselves public.
* :class:`PublicTransparencyLedger` verifies signature, sequence, chain, timestamps and *replays the
  rate limit from the signed timestamps*, so an exporter that exceeded the cap is provably caught.
"""

from __future__ import annotations

import hashlib
import struct
from collections import deque
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.wire import sign, verify

RATE_LIMIT = 1_000_000  # bytes per second (A40 p. 10)
US_PER_S = 1_000_000
SIGNATURE_BYTES = 64
CTX_BATCH = b"HWGOV-TRANSPARENCY-BATCH-v1"
GENESIS = hashlib.sha256(b"hwgov-transparency-genesis").digest()
_HEADER = struct.Struct(">4sQ32sQQH")  # magic, seq, prev, t_us, refused_bytes, n_records


def exfiltration_days(nbytes: float, rate: float = RATE_LIMIT) -> float:
    """Minimum days to move ``nbytes`` through the boundary (e.g. 812 GB of weights -> 9.4 days)."""
    return nbytes / rate / 86_400


@dataclass(frozen=True)
class Record:
    kind: str  # e.g. "config", "code", "log", "eval"
    payload: bytes

    def encode(self) -> bytes:
        kind = self.kind.encode()
        return struct.pack(">BI", len(kind), len(self.payload)) + kind + self.payload

    @property
    def digest(self) -> bytes:
        return hashlib.sha256(self.encode()).digest()


@dataclass(frozen=True)
class Batch:
    seq: int
    prev: bytes
    t_us: int
    refused_bytes: int
    records: tuple[Record, ...]
    signature: bytes = b""

    def body(self) -> bytes:
        header = _HEADER.pack(b"TRB1", self.seq, self.prev, self.t_us, self.refused_bytes, len(self.records))
        return header + b"".join(r.encode() for r in self.records)

    @property
    def wire_size(self) -> int:
        return len(self.body()) + SIGNATURE_BYTES

    @property
    def digest(self) -> bytes:
        return hashlib.sha256(self.body() + self.signature).digest()


class _ByteBucket:
    """Exact integer token bucket: level in byte-microseconds (bytes x 10^6)."""

    def __init__(self, rate: int, burst: int, t0_us: int) -> None:
        self.rate, self.cap = rate, burst * US_PER_S
        self.level = 0  # fail-closed start
        self.t_us = t0_us

    def refill(self, now_us: int) -> None:
        if now_us > self.t_us:
            self.level = min(self.cap, self.level + (now_us - self.t_us) * self.rate)
            self.t_us = now_us

    def take(self, nbytes: int) -> bool:
        need = nbytes * US_PER_S
        if need > self.level:
            return False
        self.level -= need
        return True


class TransparencyExporter:
    """The only egress from an R&D boundary."""

    def __init__(
        self,
        signer: Ed25519PrivateKey,
        *,
        t0_us: int = 0,
        rate: int = RATE_LIMIT,
        burst: int = RATE_LIMIT,
        max_backlog: int = 8 * RATE_LIMIT,
        batch_bytes: int = 64_000,
    ) -> None:
        if not 0 < rate <= RATE_LIMIT:
            raise ValueError("exporter rate must be within the 1 MB/s treaty cap")
        if batch_bytes + SIGNATURE_BYTES > burst:
            raise ValueError("a full batch must fit in the bucket")
        self._signer = signer
        self._bucket = _ByteBucket(rate, burst, t0_us)
        self._queue: deque[Record] = deque()
        self.batch_bytes = batch_bytes
        self.max_backlog = max_backlog
        self.backlog_bytes = 0
        self.refused_bytes = 0  # not yet published
        self.violations = 0
        self.seq = 0
        self.head = GENESIS

    @property
    def max_record_bytes(self) -> int:
        return self.batch_bytes - _HEADER.size

    def submit(self, record: Record) -> bool:
        """Queue a record for export; ``False`` (and a published violation) if the backlog is full."""
        size = len(record.encode())
        if size > self.max_record_bytes:
            raise ValueError("record larger than a batch; chunk it")
        if self.backlog_bytes + size > self.max_backlog:
            self.refused_bytes += size
            self.violations += 1
            return False
        self._queue.append(record)
        self.backlog_bytes += size
        return True

    def poll(self, now_us: int) -> list[Batch]:
        """Emit every batch the rate allows at ``now_us``."""
        self._bucket.refill(now_us)
        out: list[Batch] = []
        while self._queue or self.refused_bytes:
            records: list[Record] = []
            size = _HEADER.size
            for record in self._queue:
                encoded = len(record.encode())
                if size + encoded > self.batch_bytes:
                    break
                records.append(record)
                size += encoded
            batch = Batch(self.seq, self.head, now_us, self.refused_bytes, tuple(records))
            if not self._bucket.take(batch.wire_size):
                break
            signed = Batch(batch.seq, batch.prev, batch.t_us, batch.refused_bytes, batch.records,
                           sign(self._signer, CTX_BATCH, batch.body()))  # fmt: skip
            for _ in records:
                self.backlog_bytes -= len(self._queue.popleft().encode())
            self.refused_bytes = 0
            self.seq += 1
            self.head = signed.digest
            out.append(signed)
        return out


class PublicTransparencyLedger:
    """The public transparent database: verifies and archives batches; replays the rate cap."""

    def __init__(
        self, exporter_key: bytes, t0_us: int = 0, rate: int = RATE_LIMIT, burst: int = RATE_LIMIT
    ) -> None:
        self.key = exporter_key
        self._bucket = _ByteBucket(rate, burst, t0_us)
        self.seq = 0
        self.head = GENESIS
        self.last_t_us = t0_us
        self.records: list[Record] = []
        self.published_refusals = 0

    def ingest(self, batch: Batch) -> list[str]:
        problems: list[str] = []
        if not verify(self.key, CTX_BATCH, batch.body(), batch.signature):
            problems.append("bad signature")
        if batch.seq != self.seq:
            problems.append(f"sequence gap: expected {self.seq}, got {batch.seq}")
        if batch.prev != self.head:
            problems.append("hash chain broken")
        if batch.t_us < self.last_t_us:
            problems.append("timestamp regression")
        self._bucket.refill(batch.t_us)
        if not self._bucket.take(batch.wire_size):
            problems.append("rate limit exceeded according to the exporter's own signed timestamps")
        if not problems:
            self.seq += 1
            self.head = batch.digest
            self.last_t_us = batch.t_us
            self.records.extend(batch.records)
            self.published_refusals += batch.refused_bytes
        return problems
