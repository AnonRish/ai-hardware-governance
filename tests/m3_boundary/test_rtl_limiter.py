"""RTL co-simulation of the pod interconnect shaper against its bit-exact Python twin.

Adversarial checklist #7 — a pod tries to exceed the inter-pod bandwidth limit: DiLoCo outer-step bursts,
CocktailSGD-style compressed all-reduce, a saturating sender, pipeline-parallel training with a reverse
gradient path, premature / repeated maintenance windows, a reset to re-arm the window, and configuration
above the synthesized ceiling. On every cycle the RTL outputs and both bucket levels must equal the twin's.

The co-simulation uses a time-compressed link profile (``SIM``); the production profile is checked
statically against the RTL defaults and proven formally in ``formal/pod_rate_limiter.sby``.
"""

from __future__ import annotations

import dataclasses
import random
import re
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from hwgov.eda.manifest import rtl_top
from hwgov.interconnect.limiter_model import (
    OUTPUT_NAMES,
    LimiterInputs,
    LimiterOutputs,
    LimiterParams,
    PodLimiterModel,
)
from hwgov.interconnect.traffic import (
    Packet,
    PacketSource,
    inference_tokens,
    max_window_bytes,
    saturating,
    sync_bursts,
)
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model
from hwgov.sim.toolchain import repo_root

pytestmark = pytest.mark.rtl

SIM = LimiterParams(
    lw=10,
    frac=8,
    tw=24,
    rw=16,
    cw=16,
    cap_a2b=64,  # 0.25 B/cycle
    cap_b2a=32,  # 0.125 B/cycle
    win_rate=4096,  # 16 B/cycle
    burst=768 << 8,  # bucket smaller than the largest descriptor (1023 B): oversize path reachable
    win_cycles=200,
    win_spacing=2000,
    epoch_cycles=500,
    demand_limit=100,
)


@pytest.fixture(scope="module")
def library() -> Path:
    return build_cxxrtl_model(
        "pod_rate_limiter", rtl_top("pod_rate_limiter").paths(), SIM.verilog_parameters()
    )


class Lockstep:
    """Drives the CXXRTL model and the twin with identical inputs; compares every output, every cycle."""

    def __init__(self, sim: CxxrtlSimulator, params: LimiterParams) -> None:
        self.sim = sim
        self.model = PodLimiterModel(params)
        self.now = 0

    def cycle(self, inp: LimiterInputs) -> LimiterOutputs:
        for name, value in dataclasses.asdict(inp).items():
            self.sim.poke(name, value)
        # Settle twice: an asserted asynchronous reset commits the flop reset values in the first
        # evaluation, and the outputs derived from them are only re-evaluated in the second.
        self.sim.step()
        self.sim.step()
        rtl = LimiterOutputs(**{name: self.sim.peek(name) for name in OUTPUT_NAMES})
        ref = self.model.step(inp)
        assert rtl == ref, f"cycle {self.now}: rtl={rtl} twin={ref}"
        self.sim.tick()
        self.now += 1
        return rtl

    def power_on(self) -> None:
        for _ in range(2):
            self.cycle(LimiterInputs(rst_n=0))

    def configure(self, rate_a2b: int, rate_b2a: int, *, uni: int = 0) -> None:
        self.cycle(LimiterInputs(cfg_valid=1, cfg_rate_a2b=rate_a2b, cfg_rate_b2a=rate_b2a, cfg_uni=uni))

    def drive(
        self,
        cycles: int,
        a2b: PacketSource | None = None,
        b2a: PacketSource | None = None,
        extra: Callable[[int], dict[str, int]] | None = None,
    ) -> list[LimiterOutputs]:
        trace: list[LimiterOutputs] = []
        for _ in range(cycles):
            t = self.now
            av, al = a2b.offer(t) if a2b else (0, 0)
            bv, bl = b2a.offer(t) if b2a else (0, 0)
            more = extra(t) if extra else {}
            out = self.cycle(LimiterInputs(a2b_valid=av, a2b_len=al, b2a_valid=bv, b2a_len=bl, **more))
            if a2b:
                a2b.resolve(t, accepted=bool(out.a2b_accept), dropped=bool(out.a2b_drop))
            if b2a:
                b2a.resolve(t, accepted=bool(out.b2a_accept), dropped=bool(out.b2a_drop))
            trace.append(out)
        return trace


@pytest.fixture
def lockstep(library: Path) -> Iterator[Lockstep]:
    with CxxrtlSimulator(library) as sim:
        ls = Lockstep(sim, SIM)
        ls.power_on()
        yield ls


def _bound(params: LimiterParams, rate: int, window: int) -> float:
    """Token-bucket bound on bytes in any ``window`` cycles: BURST + window * rate (bytes)."""
    return (params.burst + window * rate) / (1 << params.frac)


def test_rtl_defaults_match_production_profile() -> None:
    text = (repo_root() / "rtl" / "interconnect" / "pod_rate_limiter.sv").read_text(encoding="utf-8")
    pattern = r"parameter\s+(?:int unsigned|logic \[\w+-1:0\])\s+(\w+)\s*=\s*(?:\d+'d)?(\d+)"
    defaults = {name: int(value) for name, value in re.findall(pattern, text)}
    assert defaults == LimiterParams.production().verilog_parameters()


def test_randomized_cosim_matches_twin(lockstep: Lockstep) -> None:
    rng = random.Random(0x7C)
    seen = dict.fromkeys(("accept", "drop", "stall", "window", "reverse", "demand", "reset"), 0)
    for _ in range(25_000):
        if rng.random() < 1 / 6000:
            seen["reset"] += 1
            lockstep.cycle(LimiterInputs(rst_n=0))
            continue
        a_len = rng.choice((0, rng.randrange(1, 64), rng.randrange(1, 1024)))
        b_len = rng.choice((0, rng.randrange(1, 64), rng.randrange(1, 1024)))
        inp = LimiterInputs(
            cfg_valid=int(rng.random() < 0.01),
            cfg_rate_a2b=rng.randrange(1 << 16),
            cfg_rate_b2a=rng.randrange(1 << 16),
            cfg_uni=int(rng.random() < 0.3),
            win_auth=int(rng.random() < 0.02),
            a2b_valid=int(rng.random() < 0.6),
            a2b_len=a_len,
            b2a_valid=int(rng.random() < 0.6),
            b2a_len=b_len,
        )
        out = lockstep.cycle(inp)
        seen["accept"] += out.a2b_accept + out.b2a_accept
        seen["drop"] += out.a2b_drop + out.b2a_drop
        seen["stall"] += int(inp.a2b_valid and not out.a2b_accept and not out.a2b_drop)
        seen["window"] += out.win_open
        seen["reverse"] += out.reverse_alert
        seen["demand"] += out.demand_alert
    assert all(count > 0 for count in seen.values()), seen  # every behaviour was exercised


@pytest.mark.parametrize(
    ("profile", "packets"),
    [
        ("diloco_outer_step", sync_bursts(12_000, period=3_000, burst_bytes=6_000, mtu=512)),
        ("cocktailsgd_allreduce", sync_bursts(12_000, period=400, burst_bytes=600, mtu=300, start=7)),
        ("saturating", saturating(12_000, mtu=512)),
    ],
)
def test_training_sync_is_shaped_to_the_cap_and_alarmed(
    lockstep: Lockstep, profile: str, packets: list[Packet]
) -> None:
    lockstep.configure(SIM.cap_a2b, SIM.cap_b2a)
    source = PacketSource(packets)
    trace = lockstep.drive(12_000, a2b=source)
    for window in (100, 1_000, 5_000, 12_000):
        assert max_window_bytes(source.deliveries, window) <= _bound(SIM, SIM.cap_a2b, window), (
            profile,
            window,
        )
    assert source.stats.delivered_bytes < source.stats.offered_bytes  # demand exceeded the cap
    assert trace[-1].demand_alert, profile  # sustained backlog raised the sticky alarm


def test_inference_traffic_passes_without_alarm(lockstep: Lockstep) -> None:
    lockstep.configure(SIM.cap_a2b, SIM.cap_b2a)
    decode = PacketSource(inference_tokens(10_000, interval=32, token_bytes=4))  # 0.125 B/cycle out
    prefill = PacketSource(
        inference_tokens(10_000, interval=128, token_bytes=8, start=3)
    )  # 0.0625 B/cycle in
    trace = lockstep.drive(10_200, a2b=decode, b2a=prefill)
    for src in (decode, prefill):
        assert src.stats.dropped_bytes == 0 and src.backlog == 0
        assert src.stats.delivered_bytes == src.stats.offered_bytes
    assert not trace[-1].demand_alert and not trace[-1].reverse_alert


def test_unidirectional_mode_blocks_reverse_gradients(lockstep: Lockstep) -> None:
    lockstep.configure(SIM.cap_a2b, SIM.cap_b2a, uni=1)
    forward = PacketSource(inference_tokens(4_000, interval=64, token_bytes=16))  # activations A->B
    gradients = PacketSource(inference_tokens(4_000, interval=64, token_bytes=16, start=5))  # B->A
    trace = lockstep.drive(4_000, a2b=forward, b2a=gradients)
    assert forward.stats.delivered_bytes > 0 and forward.stats.dropped_bytes == 0
    assert gradients.stats.delivered_bytes == 0
    assert gradients.stats.dropped_bytes == gradients.stats.offered_bytes
    assert all(o.reverse_alert for o in trace[6:])  # raised on the first reverse packet, sticky


def test_window_needs_auth_and_spacing_and_reset_cannot_rearm(lockstep: Lockstep) -> None:
    lockstep.configure(SIM.cap_a2b, SIM.cap_b2a)
    early = lockstep.drive(20, extra=lambda _t: {"win_auth": 1})  # spacing not yet elapsed since reset
    assert not any(o.win_open for o in early)
    lockstep.drive(SIM.win_spacing)  # idle until the spacing has elapsed (counted from reset)
    first_open = lockstep.now + 1
    bulk = PacketSource(saturating(400, mtu=512))
    trace = lockstep.drive(1, extra=lambda _t: {"win_auth": 1}) + lockstep.drive(
        SIM.win_cycles + 50, a2b=bulk
    )
    assert sum(o.win_open for o in trace) == SIM.win_cycles  # open for exactly WIN_CYCLES cycles
    assert trace[1].win_open and not trace[SIM.win_cycles + 1].win_open
    assert bulk.stats.delivered_bytes > 2 * _bound(SIM, SIM.cap_a2b, SIM.win_cycles + 50)  # high bandwidth
    # Authorizations keep arriving; the next window opens exactly WIN_SPACING + 1 cycles after the first.
    again_start = lockstep.now
    again = lockstep.drive(SIM.win_spacing, extra=lambda _t: {"win_auth": 1})
    reopened = again_start + next(i for i, o in enumerate(again) if o.win_open)
    assert reopened - first_open == SIM.win_spacing + 1
    # Resetting the limiter (e.g. to obtain a fresh window) restarts the spacing timer instead.
    lockstep.power_on()
    lockstep.configure(SIM.cap_a2b, SIM.cap_b2a)
    after_reset = lockstep.drive(SIM.win_spacing - 5, extra=lambda _t: {"win_auth": 1})
    assert not any(o.win_open for o in after_reset)


def test_fail_closed_until_configured_and_rates_clamped(lockstep: Lockstep) -> None:
    pre = PacketSource(inference_tokens(200, interval=10, token_bytes=4))
    lockstep.drive(200, a2b=pre)
    assert pre.stats.delivered_bytes == 0 and pre.stats.dropped_bytes == pre.stats.offered_bytes
    lockstep.configure(0xFFFF, 0xFFFF)  # request far above the synthesized ceilings
    assert lockstep.sim.peek("rate_a2b_q") == SIM.cap_a2b and lockstep.sim.peek("rate_b2a_q") == SIM.cap_b2a
    lockstep.configure(1, 1, uni=1)  # a second configuration is ignored until reset
    assert lockstep.sim.peek("rate_a2b_q") == SIM.cap_a2b and lockstep.sim.peek("uni_q") == 0
    zero_len = PacketSource(inference_tokens(50, interval=10, token_bytes=0))
    oversize = PacketSource(saturating(5, mtu=1_000))  # longer than the 768-byte bucket: never conformant
    lockstep.drive(60, a2b=zero_len, b2a=oversize)
    assert zero_len.backlog == 0 and zero_len.stats.delivered_bytes == 0
    assert oversize.stats.dropped_bytes == 5 * 1_000 and oversize.stats.delivered_bytes == 0
