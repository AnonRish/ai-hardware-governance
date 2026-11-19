"""Bit-exact Python twin of ``rtl/interconnect/pod_rate_limiter.sv`` plus its parameter profiles.

The twin reproduces the RTL cycle by cycle: ``step`` returns the combinational outputs for the current
state and inputs (what the RTL drives before the clock edge) and then applies the edge with the RTL's
non-blocking semantics. A cycle with ``rst_n == 0`` resets the state first (the RTL reset is
asynchronous). Randomized co-simulation against the CXXRTL model checks every output and both bucket
levels on every cycle (``tests/m3_boundary/test_rtl_limiter.py``).

Units: bucket levels and rates are in 2^-FRAC bytes; rates are per clock cycle. Rate ceilings are always
rounded *down* when converted from bytes/s, so the synthesized cap never exceeds the treaty figure.
"""

from __future__ import annotations

from dataclasses import dataclass


def rate_increment(bytes_per_s: int, clock_hz: int, frac: int) -> int:
    """Per-cycle bucket increment (2^-frac bytes) for ``bytes_per_s``, rounded down."""
    return (bytes_per_s << frac) // clock_hz


def bytes_per_second(increment: int, clock_hz: int, frac: int) -> float:
    """Sustained rate (bytes/s) admitted by a per-cycle increment."""
    return increment * clock_hz / (1 << frac)


@dataclass(frozen=True)
class LimiterParams:
    """RTL parameters. Defaults are the production profile (see :meth:`production`)."""

    lw: int = 14
    frac: int = 24
    tw: int = 40
    rw: int = 32
    cw: int = 48
    cap_a2b: int = 8388
    cap_b2a: int = 8388
    win_rate: int = 3_355_443_200
    burst: int = 274_877_906_944
    win_cycles: int = 15_000_000_000
    win_spacing: int = 43_200_000_000_000
    epoch_cycles: int = 250_000_000
    demand_limit: int = 25_000_000

    @staticmethod
    def production(
        clock_hz: int = 250_000_000,
        *,
        egress_bytes_per_s: int = 125_000,
        ingress_bytes_per_s: int = 125_000,
        window_bytes_per_s: int = 50_000_000_000,
        burst_bytes: int = 16_384,
        window_s: int = 60,
        spacing_s: int = 48 * 3600,
        epoch_s: int = 1,
        demand_fraction_pct: int = 10,
    ) -> LimiterParams:
        """Profile for a ``clock_hz`` link clock: MIRI p. 127's 125 KB/s per direction by default, a
        400 Gb/s (50 GB/s) maintenance window of ``window_s`` at most once per ``spacing_s``
        (MIRI pp. 121, 127), and a demand alarm when more than ``demand_fraction_pct`` % of an epoch's
        port-cycles are stalled."""
        frac = 24
        params = LimiterParams(
            frac=frac,
            cap_a2b=rate_increment(egress_bytes_per_s, clock_hz, frac),
            cap_b2a=rate_increment(ingress_bytes_per_s, clock_hz, frac),
            win_rate=rate_increment(window_bytes_per_s, clock_hz, frac),
            burst=burst_bytes << frac,
            win_cycles=window_s * clock_hz,
            win_spacing=spacing_s * clock_hz,
            epoch_cycles=epoch_s * clock_hz,
            demand_limit=epoch_s * clock_hz * demand_fraction_pct // 100,
        )
        params.validate()
        return params

    @staticmethod
    def asymmetric(clock_hz: int = 250_000_000) -> LimiterParams:
        """MIRI p. 125 inference profile: 85 KB/s ingress (prefill), 17 KB/s egress (decode)."""
        return LimiterParams.production(clock_hz, egress_bytes_per_s=17_000, ingress_bytes_per_s=85_000)

    def validate(self) -> None:
        """Raise ``ValueError`` if the parameters violate the RTL's documented constraints."""
        checks = {
            "LW + FRAC < TW": self.lw + self.frac < self.tw,
            "rates fit RW": max(self.cap_a2b, self.cap_b2a, self.win_rate) < (1 << self.rw),
            "RW <= TW": self.rw <= self.tw,
            "BURST + max rate < 2^TW": self.burst + max(self.cap_a2b, self.cap_b2a, self.win_rate)
            < (1 << self.tw),
            "BURST holds at least one byte": self.burst >= (1 << self.frac),
            "1 <= WIN_CYCLES <= WIN_SPACING < 2^CW": 1
            <= self.win_cycles
            <= self.win_spacing
            < (1 << self.cw),
            "1 <= EPOCH_CYCLES < 2^CW": 1 <= self.epoch_cycles < (1 << self.cw),
            "DEMAND_LIMIT < 2^CW": 0 <= self.demand_limit < (1 << self.cw),
        }
        failed = [name for name, ok in checks.items() if not ok]
        if failed:
            raise ValueError(f"invalid limiter parameters: {', '.join(failed)}")

    def verilog_parameters(self) -> dict[str, int]:
        return {
            "LW": self.lw,
            "FRAC": self.frac,
            "TW": self.tw,
            "RW": self.rw,
            "CW": self.cw,
            "CAP_A2B": self.cap_a2b,
            "CAP_B2A": self.cap_b2a,
            "WIN_RATE": self.win_rate,
            "BURST": self.burst,
            "WIN_CYCLES": self.win_cycles,
            "WIN_SPACING": self.win_spacing,
            "EPOCH_CYCLES": self.epoch_cycles,
            "DEMAND_LIMIT": self.demand_limit,
        }

    @property
    def burst_bytes(self) -> int:
        return self.burst >> self.frac


@dataclass(frozen=True)
class LimiterInputs:
    rst_n: int = 1
    cfg_valid: int = 0
    cfg_rate_a2b: int = 0
    cfg_rate_b2a: int = 0
    cfg_uni: int = 0
    win_auth: int = 0
    a2b_valid: int = 0
    a2b_len: int = 0
    b2a_valid: int = 0
    b2a_len: int = 0


@dataclass(frozen=True)
class LimiterOutputs:
    a2b_accept: int
    a2b_drop: int
    b2a_accept: int
    b2a_drop: int
    configured: int
    win_open: int
    reverse_alert: int
    demand_alert: int
    tokens_a2b: int
    tokens_b2a: int


OUTPUT_NAMES: tuple[str, ...] = tuple(LimiterOutputs.__dataclass_fields__)


class PodLimiterModel:
    """Cycle-accurate twin of ``pod_rate_limiter``."""

    def __init__(self, params: LimiterParams) -> None:
        params.validate()
        self.p = params
        self.configured = self.uni = self.rate_a2b = self.rate_b2a = 0
        self.win = self.win_left = self.since = 0
        self.tok_a2b = self.tok_b2a = 0
        self.rev_alert = self.dem_alert = self.ep = self.stall = 0

    def reset(self) -> None:
        """Asynchronous reset: every register returns to its reset value (fail-closed, window not armed)."""
        self.configured = self.uni = self.rate_a2b = self.rate_b2a = 0
        self.win = self.win_left = self.since = 0
        self.tok_a2b = self.tok_b2a = 0
        self.rev_alert = self.dem_alert = self.ep = self.stall = 0

    # -- combinational -----------------------------------------------------------------------------------
    def _bad(self, length: int, *, reverse: bool) -> bool:
        p = self.p
        closed = reverse and bool(self.uni)
        return not self.configured or closed or length == 0 or (length << p.frac) > p.burst

    def _bucket_next(self, tok: int, spend: int, rate: int) -> int:
        total = tok - spend + rate
        return self.p.burst if total > self.p.burst else total

    def step(self, inp: LimiterInputs) -> LimiterOutputs:
        """Drive one clock cycle; return the outputs observed before the clock edge."""
        p = self.p
        if not inp.rst_n:
            self.reset()
        a_len = inp.a2b_len & ((1 << p.lw) - 1)
        b_len = inp.b2a_len & ((1 << p.lw) - 1)
        a_bad = self._bad(a_len, reverse=False)
        b_bad = self._bad(b_len, reverse=True)
        a_fit = self.tok_a2b >= (a_len << p.frac)
        b_fit = self.tok_b2a >= (b_len << p.frac)
        a_accept = int(bool(inp.a2b_valid) and not a_bad and a_fit)
        b_accept = int(bool(inp.b2a_valid) and not b_bad and b_fit)
        a_stall = int(bool(inp.a2b_valid) and not a_bad and not a_fit)
        b_stall = int(bool(inp.b2a_valid) and not b_bad and not b_fit)
        out = LimiterOutputs(
            a2b_accept=a_accept,
            a2b_drop=int(bool(inp.a2b_valid) and a_bad),
            b2a_accept=b_accept,
            b2a_drop=int(bool(inp.b2a_valid) and b_bad),
            configured=self.configured,
            win_open=self.win,
            reverse_alert=self.rev_alert,
            demand_alert=self.dem_alert,
            tokens_a2b=self.tok_a2b,
            tokens_b2a=self.tok_b2a,
        )
        if not inp.rst_n:
            return out  # reset dominates the clock edge
        self._edge(
            inp, a_len << p.frac if a_accept else 0, b_len << p.frac if b_accept else 0, a_stall + b_stall
        )
        return out

    # -- sequential (non-blocking: every next value is computed from the pre-edge state) -------------------
    def _edge(self, inp: LimiterInputs, spend_a: int, spend_b: int, stalls: int) -> None:
        p = self.p
        rmask = (1 << p.rw) - 1
        cmask = (1 << p.cw) - 1
        configured, win, uni = self.configured, self.win, self.uni
        win_start = configured and not win and inp.win_auth and self.since >= p.win_spacing
        eff_a = p.win_rate if win else self.rate_a2b
        eff_b = p.win_rate if win else self.rate_b2a
        stall_sum = self.stall + stalls

        if not configured and inp.cfg_valid:
            self.configured = 1
            self.uni = inp.cfg_uni & 1
            self.rate_a2b = min(inp.cfg_rate_a2b & rmask, p.cap_a2b)
            self.rate_b2a = min(inp.cfg_rate_b2a & rmask, p.cap_b2a)

        if win_start:
            self.win, self.win_left, self.since = 1, p.win_cycles, 0
        else:
            if win:
                if self.win_left == 1:
                    self.win = 0
                self.win_left = (self.win_left - 1) & cmask
            if self.since < p.win_spacing:
                self.since += 1

        if configured:
            self.tok_a2b = self._bucket_next(self.tok_a2b, spend_a, eff_a)
            self.tok_b2a = self._bucket_next(self.tok_b2a, spend_b, eff_b)

        if inp.b2a_valid and configured and uni:
            self.rev_alert = 1
        if stall_sum >= p.demand_limit:
            self.dem_alert = 1
        if self.ep == p.epoch_cycles - 1:
            self.ep, self.stall = 0, 0
        else:
            self.ep += 1
            self.stall = min(stall_sum, cmask)
