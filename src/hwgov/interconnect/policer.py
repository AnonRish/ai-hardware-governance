"""Independent Python implementation of ``netgw/tb_core.h`` (Q32.32 token-bucket policer).

Used to cross-check the C core (compiled to a DLL and driven through ctypes) on randomized traffic, and
by ``tc_config`` to compute the eBPF map values. Integer arithmetic mirrors the C code exactly; the
assertions document the overflow bounds the C code relies on (every intermediate < 2^64).
"""

from __future__ import annotations

from dataclasses import dataclass

NS_PER_S = 1_000_000_000
MAX_BURST_BYTES = 1 << 30
MAX_RATE_Q32 = 1 << 62
U64 = (1 << 64) - 1


@dataclass(frozen=True)
class TbConfig:
    rate_q32: int
    burst_q32: int
    fill_ns: int

    @staticmethod
    def make(bytes_per_s: int, burst_bytes: int) -> TbConfig:
        whole, part = divmod(bytes_per_s, NS_PER_S)
        if burst_bytes <= 0 or burst_bytes >= MAX_BURST_BYTES or whole >= (1 << 30):
            raise ValueError("token-bucket configuration out of range")
        rate = (whole << 32) + ((part << 32) // NS_PER_S)
        if rate >= MAX_RATE_Q32:
            raise ValueError("rate too large")
        burst = burst_bytes << 32
        return TbConfig(rate, burst, burst // rate + 1 if rate else U64)


class TokenBucketPolicer:
    """Same semantics as ``tb_admit``: refill (monotonic clock, clamped), then pass or drop."""

    def __init__(self, cfg: TbConfig, now_ns: int = 0) -> None:
        self.cfg = cfg
        self.tokens_q32 = 0
        self.last_ns = now_ns

    def admit(self, now_ns: int, length: int) -> bool:
        cfg = self.cfg
        elapsed = min(max(now_ns - self.last_ns, 0), cfg.fill_ns)
        tokens = self.tokens_q32 + elapsed * cfg.rate_q32
        assert tokens <= U64, "C core would overflow"
        tokens = min(tokens, cfg.burst_q32)
        self.last_ns = max(self.last_ns, now_ns)
        need = length << 32
        if length == 0 or need > cfg.burst_q32 or tokens < need:
            self.tokens_q32 = tokens
            return False
        self.tokens_q32 = tokens - need
        return True
