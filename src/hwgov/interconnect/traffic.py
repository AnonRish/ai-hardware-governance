"""Offered-load generators for the interconnect limiter (cycle-level packet arrivals).

Profiles produce ``Packet(arrival_cycle, length)`` lists for one port; :class:`PacketSource` presents the
head-of-line packet once it has arrived and holds it while the limiter stalls it (shaping by
backpressure), recording delivered / dropped bytes and stall cycles.

* :func:`inference_tokens` — sampled tokens leaving (decode) or prompts entering (prefill) a pod at a
  steady token rate, a few bytes per token;
* :func:`sync_bursts` — periodic synchronisation bursts: DiLoCo outer steps (pseudo-gradient exchange
  every H inner steps) or CocktailSGD-style compressed all-reduce (smaller, more frequent bursts);
* :func:`saturating` — a sender that always has a maximum-size packet waiting.

Scaling: the RTL co-simulation runs a time-compressed link (small clock, small parameters); the shapes
(burst size relative to the bucket, duty cycle relative to the epoch) are what the alarms respond to.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class Packet:
    arrival: int
    length: int


def inference_tokens(cycles: int, interval: int, token_bytes: int, start: int = 0) -> list[Packet]:
    """One ``token_bytes`` packet every ``interval`` cycles (a steady token stream)."""
    return [Packet(t, token_bytes) for t in range(start, cycles, interval)]


def sync_bursts(cycles: int, period: int, burst_bytes: int, mtu: int, start: int = 0) -> list[Packet]:
    """Every ``period`` cycles, ``burst_bytes`` offered at once as MTU-sized packets."""
    packets: list[Packet] = []
    for t in range(start, cycles, period):
        remaining = burst_bytes
        while remaining > 0:
            size = min(mtu, remaining)
            packets.append(Packet(t, size))
            remaining -= size
    return packets


def saturating(cycles: int, mtu: int) -> list[Packet]:
    """A backlog of MTU packets all available from cycle 0 (more than the link can ever carry)."""
    return [Packet(0, mtu) for _ in range(cycles)]


@dataclass
class SourceStats:
    offered_bytes: int = 0
    delivered_bytes: int = 0
    dropped_bytes: int = 0
    stall_cycles: int = 0


class PacketSource:
    """Presents the head-of-line packet once it has arrived; keeps offering it while stalled."""

    def __init__(self, packets: list[Packet]) -> None:
        self._queue = deque(sorted(packets, key=lambda p: p.arrival))
        self.stats = SourceStats(offered_bytes=sum(p.length for p in packets))
        self.deliveries: list[tuple[int, int]] = []  # (cycle, bytes) of every accepted packet

    def offer(self, now: int) -> tuple[int, int]:
        """``(valid, length)`` to drive on the port this cycle."""
        if self._queue and self._queue[0].arrival <= now:
            return 1, self._queue[0].length
        return 0, 0

    def resolve(self, now: int, *, accepted: bool, dropped: bool) -> None:
        """Apply the limiter's decision for the packet offered at ``now``."""
        valid, length = self.offer(now)
        if not valid:
            if accepted or dropped:
                raise AssertionError("limiter acted on a port with no packet offered")
            return
        if accepted and dropped:
            raise AssertionError("packet both accepted and dropped")
        if accepted:
            self._queue.popleft()
            self.stats.delivered_bytes += length
            self.deliveries.append((now, length))
        elif dropped:
            self._queue.popleft()
            self.stats.dropped_bytes += length
        else:
            self.stats.stall_cycles += 1

    @property
    def backlog(self) -> int:
        return len(self._queue)


def max_window_bytes(deliveries: list[tuple[int, int]], window: int) -> int:
    """Largest number of bytes delivered within any ``window`` consecutive cycles (two-pointer sweep)."""
    best = total = 0
    lo = 0
    for hi in range(len(deliveries)):
        total += deliveries[hi][1]
        while deliveries[hi][0] - deliveries[lo][0] >= window:
            total -= deliveries[lo][1]
            lo += 1
        best = max(best, total)
    return best
