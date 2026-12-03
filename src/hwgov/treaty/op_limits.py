"""MIRI26 Art. VII.3 (Mandatory Power-Off State) and VII.4 (dynamic operational limits): policy layer and the
cycle-exact reference model of ``rtl/interconnect/op_limits_gate.sv``.

* ``DynamicCaps`` — the CTB's VII.4 restrictions: allowed numerical precisions, FLOP/s and memory-bandwidth
  rates with burst allowances, and (for ``pod_rate_limiter``) inter-chip bandwidth. MIRI26 gives no numbers;
  every value is configuration. ``to_rtl_config`` converts rates to per-cycle token increments in 2^-FRAC
  units with exact integer arithmetic (rounding *down*, so the silicon never exceeds the cap).
* ``PowerOffPolicy`` — VII.3: where verification is judged insufficient, hardware must be powered off and its
  non-operation continually verified. The decision input is the set of verification channels VII.1 lists;
  their weights and the confidence threshold are configuration
  (``verification_confidence_power_off_threshold`` in ``specs/vcad_policy_params.json``; MIRI26 gives no
  number).
* ``ResumeOrder`` — a quorum-signed CTB order; the guarantee processor raises ``resume_req`` only after
  verifying it (the RTL leaves PO_OFF only on ``resume_req``). Raising ``power_off_req`` needs no
  authentication (fail-safe direction).
* ``OpLimitsGateModel`` — bit-exact twin of the RTL for lockstep co-simulation.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import IntEnum
from fractions import Fraction

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.wire import count_valid_quorum, sign

CTX_RESUME = b"HWGOV-MIRI-RESUME-v1"


class Precision(IntEnum):
    """Precision codes on the ``op_prec`` port (this repository's assignment)."""

    FP64 = 0
    FP32 = 1
    TF32 = 2
    BF16 = 3
    FP16 = 4
    FP8 = 5
    INT8 = 6
    FP4 = 7


@dataclass(frozen=True)
class RtlLimits:
    """Synthesized ceilings and fixed-point format of one op_limits_gate instance (RTL parameters)."""

    frac: int = 8
    tw: int = 48
    cap_frate: int = 1_048_576
    cap_mrate: int = 524_288
    cap_fburst: int = 268_435_456
    cap_mburst: int = 134_217_728


@dataclass(frozen=True)
class RtlConfig:
    prec_mask: int
    flop_rate: int
    flop_burst: int
    mem_rate: int
    mem_burst: int


@dataclass(frozen=True)
class DynamicCaps:
    allowed_precisions: frozenset[Precision]
    flop_per_second: int
    flop_burst: int
    mem_bytes_per_second: int
    mem_burst_bytes: int
    interchip_bits_per_second: int | None = None
    min_link_latency_ns: int | None = None

    def link_delay_cycles(self, link_clock_hz: int, max_delay: int = 16) -> int | None:
        """``cfg_delay`` for ``link_latency_floor`` (``None``: no latency restriction configured)."""
        if self.min_link_latency_ns is None:
            return None
        return latency_floor_cycles(self.min_link_latency_ns, link_clock_hz, max_delay)

    def to_rtl_config(self, clock_hz: int, limits: RtlLimits = RtlLimits()) -> RtlConfig:
        if clock_hz <= 0:
            raise ValueError("clock must be positive")
        scale = 1 << limits.frac
        mask = 0
        for p in self.allowed_precisions:
            mask |= 1 << int(p)
        # Floor division: the configured silicon rate never exceeds the CTB cap.
        return RtlConfig(
            prec_mask=mask,
            flop_rate=min(self.flop_per_second * scale // clock_hz, (1 << 32) - 1),
            flop_burst=min(self.flop_burst * scale, (1 << limits.tw) - 1),
            mem_rate=min(self.mem_bytes_per_second * scale // clock_hz, (1 << 32) - 1),
            mem_burst=min(self.mem_burst_bytes * scale, (1 << limits.tw) - 1),
        )


def effective_flop_per_second(config: RtlConfig, clock_hz: int, limits: RtlLimits = RtlLimits()) -> Fraction:
    """Long-run FLOP/s the silicon admits under a configuration (after the synthesized ceiling)."""
    rate = min(config.flop_rate, limits.cap_frate)
    return Fraction(rate * clock_hz, 1 << limits.frac)


# ---------------------------------------------------------------------------------------------------
# VII.4(a) latency floor (rtl/interconnect/link_latency_floor.sv)
# ---------------------------------------------------------------------------------------------------


def latency_floor_cycles(min_latency_ns: int, link_clock_hz: int, max_delay: int) -> int:
    """Link-cycle delay enforcing *at least* ``min_latency_ns`` (rounded up, so the floor always holds)."""
    if min_latency_ns <= 0 or link_clock_hz <= 0:
        raise ValueError("latency and clock must be positive")
    cycles = -(-min_latency_ns * link_clock_hz // 1_000_000_000)
    if cycles > max_delay:
        raise ValueError(f"a {cycles}-cycle floor exceeds the synthesized MAX_DELAY ({max_delay})")
    return cycles


@dataclass
class LinkLatencyFloorModel:
    """Bit-exact twin of ``link_latency_floor``: stage k holds the word that entered k + 1 cycles ago."""

    width: int = 32
    max_delay: int = 16
    cfg: bool = False
    delay: int = 1
    valid: list[bool] = field(default_factory=list)
    data: list[int] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.max_delay < 2:
            raise ValueError("MAX_DELAY must be at least 2")
        self.valid = [False] * self.max_delay
        self.data = [0] * self.max_delay

    def outputs(self) -> tuple[bool, bool, int]:
        """(in_ready, out_valid, out_data) for the current state."""
        tap = self.delay - 1
        out_valid = self.cfg and self.valid[tap]
        return self.cfg, out_valid, self.data[tap] if out_valid else 0

    def step(self, *, cfg_valid: bool, cfg_delay: int, in_valid: bool, in_data: int) -> None:
        if not self.cfg:
            if cfg_valid:
                self.cfg = True
                self.delay = 1 if cfg_delay == 0 else min(cfg_delay, self.max_delay)
            return
        word = in_data & ((1 << self.width) - 1) if in_valid else 0
        self.valid = [in_valid, *self.valid[:-1]]
        self.data = [word, *self.data[:-1]]


# ---------------------------------------------------------------------------------------------------
# VII.3 power-off policy and resume orders
# ---------------------------------------------------------------------------------------------------

VERIFICATION_CHANNELS = (
    "inspectors_on_site",
    "tamper_evident_cameras",
    "power_measurement",
    "thermal_measurement",
    "network_measurement",
    "on_chip_mechanisms",
    "workload_declarations",
    "declared_workload_reruns",
)


@dataclass(frozen=True)
class PowerOffPolicy:
    threshold: Fraction
    weights: Mapping[str, int] = field(default_factory=lambda: dict.fromkeys(VERIFICATION_CHANNELS, 1))

    def confidence(self, channel_ok: Mapping[str, bool]) -> Fraction:
        unknown = set(channel_ok) - set(self.weights)
        if unknown:
            raise ValueError(f"unknown verification channels {sorted(unknown)}")
        total = sum(self.weights.values())
        return Fraction(sum(w for name, w in self.weights.items() if channel_ok.get(name, False)), total)

    def must_power_off(self, channel_ok: Mapping[str, bool]) -> bool:
        """VII.3: insufficient verification => Mandatory Power-Off State (missing reports count as failed)."""
        return self.confidence(channel_ok) < self.threshold


@dataclass(frozen=True)
class ResumeOrder:
    facility_id: bytes
    order_id: int
    issued_at: int
    confidence_num: int
    confidence_den: int

    def body(self) -> bytes:
        if len(self.facility_id) != 16:
            raise ValueError("facility id is 16 bytes")
        return (
            b"RSM1"
            + self.facility_id
            + struct.pack(">QQII", self.order_id, self.issued_at, self.confidence_num, self.confidence_den)
        )


def sign_resume(
    order: ResumeOrder, keys: Sequence[Ed25519PrivateKey], signers: Sequence[int]
) -> list[tuple[int, bytes]]:
    return [(i, sign(keys[i], CTX_RESUME, order.body())) for i in signers]


def resume_authorized(
    order: ResumeOrder,
    signatures: list[tuple[int, bytes]],
    *,
    authorities: list[bytes],
    threshold: int,
    policy: PowerOffPolicy,
    last_order_id: int,
    facility_id: bytes,
    now: int,
    max_age_s: int,
) -> bool:
    """The guarantee processor's check before raising ``resume_req``: a fresh order ID, an order for *this*
    facility, issued no later than ``now`` and at most ``max_age_s`` before it (a stale or foreign order
    cannot be replayed — Gate 3 audit finding 9), enough verification confidence, and a CTB quorum."""
    if order.order_id <= last_order_id or order.confidence_den <= 0:
        return False
    if order.facility_id != facility_id or not 0 <= now - order.issued_at <= max_age_s:
        return False
    if Fraction(order.confidence_num, order.confidence_den) < policy.threshold:
        return False
    return count_valid_quorum(CTX_RESUME, order.body(), signatures, authorities) >= threshold


# ---------------------------------------------------------------------------------------------------
# Cycle-exact model of op_limits_gate
# ---------------------------------------------------------------------------------------------------

PO_UNCONF, PO_RUN, PO_OFF = 0, 1, 2


@dataclass(frozen=True)
class OpInputs:
    cfg_valid: bool = False
    cfg: RtlConfig = RtlConfig(0, 0, 0, 0, 0)
    power_off_req: bool = False
    resume_req: bool = False
    op_valid: bool = False
    op_prec: int = 0
    op_flops: int = 0
    op_bytes: int = 0


@dataclass(frozen=True)
class OpOutputs:
    grant: bool
    stall: bool
    reject: bool
    power_enable: bool
    configured: bool
    powered_off: bool
    violation_count: int
    off_cycles: int
    flop_tokens: int
    mem_tokens: int


@dataclass
class OpLimitsGateModel:
    """Twin of ``op_limits_gate``. ``off_latch`` is the always-on power-off order: :meth:`reset` (the
    functional reset) keeps it, so an order survives resets exactly as in silicon."""

    limits: RtlLimits = field(default_factory=RtlLimits)
    state: int = PO_UNCONF
    off_latch: bool = False
    cfg: bool = False
    mask: int = 0
    frate: int = 0
    mrate: int = 0
    fburst: int = 0
    mburst: int = 0
    ftok: int = 0
    mtok: int = 0
    viol: int = 0
    off: int = 0

    def _fx(self, value: int) -> int:
        return (value & 0xFFFF) << self.limits.frac

    def _bucket(self, tok: int, spend: int, rate: int, burst: int) -> int:
        tw = self.limits.tw
        total = ((tok - spend) % (1 << tw)) + rate
        return burst if total > burst else total % (1 << tw)

    def outputs(self, inp: OpInputs) -> OpOutputs:
        flops, nbytes = self._fx(inp.op_flops), self._fx(inp.op_bytes)
        prec_ok = bool((self.mask >> (inp.op_prec & 7)) & 1)
        fits = flops <= self.fburst and nbytes <= self.mburst
        enough = self.ftok >= flops and self.mtok >= nbytes
        running = self.state == PO_RUN
        grant = inp.op_valid and running and prec_ok and fits and enough
        stall = inp.op_valid and running and prec_ok and fits and not enough
        return OpOutputs(
            grant,
            stall,
            inp.op_valid and not grant and not stall,
            running and not self.off_latch,
            self.cfg,
            self.state == PO_OFF or self.off_latch,
            self.viol,
            self.off,
            self.ftok,
            self.mtok,
        )

    def step(self, inp: OpInputs) -> OpOutputs:
        out = self.outputs(inp)
        lim = self.limits
        latch_next = True if inp.power_off_req else (self.off_latch and not inp.resume_req)
        if self.state == PO_OFF:
            if inp.op_valid and self.viol != 0xFFFF_FFFF:
                self.viol += 1
            if self.off != (1 << 64) - 1:
                self.off += 1
        if inp.power_off_req or (self.off_latch and not inp.resume_req):
            self.state, self.ftok, self.mtok = PO_OFF, 0, 0
        elif self.state == PO_UNCONF:
            if inp.cfg_valid and not self.cfg:
                c = inp.cfg
                self.cfg, self.mask = True, c.prec_mask & 0xFF
                self.frate, self.mrate = min(c.flop_rate, lim.cap_frate), min(c.mem_rate, lim.cap_mrate)
                self.fburst, self.mburst = min(c.flop_burst, lim.cap_fburst), min(c.mem_burst, lim.cap_mburst)
                self.state = PO_RUN
        elif self.state == PO_RUN:
            spend_f = self._fx(inp.op_flops) if out.grant else 0
            spend_m = self._fx(inp.op_bytes) if out.grant else 0
            self.ftok = self._bucket(self.ftok, spend_f, self.frate, self.fburst)
            self.mtok = self._bucket(self.mtok, spend_m, self.mrate, self.mburst)
        elif self.state == PO_OFF and inp.resume_req:
            self.state = PO_RUN if self.cfg else PO_UNCONF
        self.off_latch = latch_next
        return out

    def reset(self, *, power_off_req: bool = False, resume_req: bool = False) -> None:
        """Functional reset (one cycle with rst_n low): every register except the always-on order latch,
        which still samples the request inputs of that cycle."""
        latch = True if power_off_req else (self.off_latch and not resume_req)
        self.__dict__.update(OpLimitsGateModel(self.limits).__dict__)
        self.off_latch = latch
