"""Extra adversarial #22 — MIRI26 VII.3 Mandatory Power-Off State and VII.4 dynamic limits.

Policy layer: CTB caps convert to silicon configuration rounding *down* (never above the cap); insufficient
verification forces power-off; resume needs a fresh, quorum-signed order for this facility, not older than
the configured age, with sufficient confidence. Silicon: ``op_limits_gate`` runs in lockstep with its
bit-exact Python twin under randomized stimulus (configuration, precision masks, token buckets, power-off,
resume and functional resets), a powered-off chip grants nothing and counts every attempted operation, and
a power-off order survives functional resets (Gate 3 audit finding 9).
"""

from __future__ import annotations

import hashlib
import random
from fractions import Fraction
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.eda.manifest import rtl_top
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model
from hwgov.treaty.op_limits import (
    VERIFICATION_CHANNELS,
    DynamicCaps,
    LinkLatencyFloorModel,
    OpInputs,
    OpLimitsGateModel,
    PowerOffPolicy,
    Precision,
    ResumeOrder,
    RtlConfig,
    RtlLimits,
    effective_flop_per_second,
    latency_floor_cycles,
    resume_authorized,
    sign_resume,
)
from hwgov.vcad.params import load_params
from hwgov.wire import public_bytes

CLOCK_HZ = 1_000_000_000
FACILITY = hashlib.sha256(b"hwgov-test:facility").digest()[:16]
MAX_AGE = load_params()["resume_order_max_age_seconds"].integer()


def test_caps_round_down_and_are_clamped_by_the_synthesized_ceiling() -> None:
    caps = DynamicCaps(
        frozenset({Precision.BF16, Precision.FP16}),
        flop_per_second=3_333_333_333_333,
        flop_burst=1_000_000,
        mem_bytes_per_second=2_000_000_000_000,
        mem_burst_bytes=500_000,
    )
    cfg = caps.to_rtl_config(CLOCK_HZ)
    assert cfg.prec_mask == (1 << Precision.BF16) | (1 << Precision.FP16)
    assert effective_flop_per_second(cfg, CLOCK_HZ) <= caps.flop_per_second
    assert caps.flop_per_second - effective_flop_per_second(cfg, CLOCK_HZ) < Fraction(CLOCK_HZ, 256)
    huge = DynamicCaps(frozenset(Precision), 10**18, 10**9, 10**18, 10**9).to_rtl_config(CLOCK_HZ)
    assert effective_flop_per_second(huge, CLOCK_HZ) == Fraction(RtlLimits().cap_frate * CLOCK_HZ, 256)


def test_insufficient_verification_forces_power_off() -> None:
    policy = PowerOffPolicy(Fraction(9, 10))
    everything = dict.fromkeys(VERIFICATION_CHANNELS, True)
    assert not policy.must_power_off(everything)
    assert policy.must_power_off({**everything, "on_chip_mechanisms": False})  # 7/8 < 0.9
    assert policy.must_power_off({})  # missing reports count as failed
    with pytest.raises(ValueError, match="unknown"):
        policy.must_power_off({"vibes": True})


def test_resume_requires_a_fresh_quorum_order_with_enough_confidence() -> None:
    keys = [
        Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"hwgov-test:ctb-{i}".encode()).digest())
        for i in range(3)
    ]
    authorities = [public_bytes(k) for k in keys]
    policy = PowerOffPolicy(Fraction(9, 10))

    def authorized(
        order: ResumeOrder,
        sigs: list[tuple[int, bytes]],
        *,
        last: int = 0,
        facility: bytes = FACILITY,
        now: int = 1_000,
    ) -> bool:
        return resume_authorized(
            order,
            sigs,
            authorities=authorities,
            threshold=2,
            policy=policy,
            last_order_id=last,
            facility_id=facility,
            now=now,
            max_age_s=MAX_AGE,
        )

    order = ResumeOrder(FACILITY, order_id=5, issued_at=1_000, confidence_num=19, confidence_den=20)
    sigs = sign_resume(order, keys, [0, 2])
    assert authorized(order, sigs, last=4)
    assert not authorized(order, sigs, last=5)
    assert not authorized(order, sigs[:1])
    low = ResumeOrder(FACILITY, 6, 1_000, 8, 10)
    assert not authorized(low, sign_resume(low, keys, [0, 1, 2]))
    tampered = ResumeOrder(FACILITY, 5, 1_000, 20, 20)  # signatures were made over 19/20
    assert not authorized(tampered, sigs)
    # Gate 3 finding 9: an order for another facility, a stale one or a future-dated one is refused.
    assert not authorized(order, sigs, facility=bytes(16))
    assert authorized(order, sigs, now=1_000 + MAX_AGE)
    assert not authorized(order, sigs, now=1_000 + MAX_AGE + 1)
    assert not authorized(order, sigs, now=999)


def test_latency_floor_rounds_up_and_respects_the_synthesized_maximum() -> None:
    assert latency_floor_cycles(10, 1_000_000_000, 16) == 10
    assert latency_floor_cycles(7, 1_500_000_000, 16) == 11  # 10.5 cycles -> 11: never below the floor
    with pytest.raises(ValueError, match="MAX_DELAY"):
        latency_floor_cycles(17, 1_000_000_000, 16)
    caps = DynamicCaps(frozenset({Precision.BF16}), 1, 1, 1, 1, min_link_latency_ns=12)
    assert caps.link_delay_cycles(1_000_000_000) == 12
    assert DynamicCaps(frozenset({Precision.BF16}), 1, 1, 1, 1).link_delay_cycles(1_000_000_000) is None


@pytest.fixture(scope="module")
def latency_library() -> Path:
    return build_cxxrtl_model("link_latency_floor", rtl_top("link_latency_floor").paths())


@pytest.fixture(scope="module")
def op_library() -> Path:
    return build_cxxrtl_model("op_limits_gate", rtl_top("op_limits_gate").paths())


@pytest.mark.rtl
@pytest.mark.parametrize(("seed", "cfg_delay"), [(11, 5), (12, 1), (13, 0), (14, 16), (15, 31)])
def test_link_latency_floor_rtl_matches_the_twin_and_never_delivers_early(
    latency_library: Path, seed: int, cfg_delay: int
) -> None:
    rng = random.Random(seed)
    model = LinkLatencyFloorModel()
    entered: dict[int, int] = {}
    delivered: list[tuple[int, int]] = []
    with CxxrtlSimulator(latency_library) as sim:
        for name in ("cfg_valid", "cfg_delay", "in_valid", "in_data"):
            sim.poke(name, 0)
        sim.poke("rst_n", 0)
        sim.tick(2)
        sim.poke("rst_n", 1)
        sim.step()
        for cycle in range(800):
            cfg_valid = cycle >= 20
            in_valid = rng.random() < 0.6
            word = (cycle << 8) | rng.randrange(256)  # unique per cycle
            for name, value in (
                ("cfg_valid", int(cfg_valid)),
                ("cfg_delay", cfg_delay),
                ("in_valid", int(in_valid)),
                ("in_data", word),
            ):
                sim.poke(name, value)
            sim.step()
            ready, out_valid, out_data = model.outputs()
            observed = (sim.peek("in_ready"), sim.peek("out_valid"), sim.peek("out_data"))
            assert observed == (int(ready), int(out_valid), out_data), f"seed {seed} cycle {cycle}"
            if out_valid:
                delivered.append((cycle, out_data))
            if in_valid and ready:
                entered[word] = cycle
            model.step(cfg_valid=cfg_valid, cfg_delay=cfg_delay, in_valid=in_valid and ready, in_data=word)
            sim.tick()
    delay = 1 if cfg_delay == 0 else min(cfg_delay, 16)
    assert delivered and all(cycle - entered[word] == delay for cycle, word in delivered)
    assert not any(c < 20 + delay for c, _ in delivered)  # fail-closed until configured


PORTS = (
    "cfg_valid",
    "cfg_prec_mask",
    "cfg_flop_rate",
    "cfg_flop_burst",
    "cfg_mem_rate",
    "cfg_mem_burst",
    "power_off_req",
    "resume_req",
    "op_valid",
    "op_prec",
    "op_flops",
    "op_bytes",
)


def _poke(sim: CxxrtlSimulator, inp: OpInputs) -> None:
    values = (
        int(inp.cfg_valid),
        inp.cfg.prec_mask,
        inp.cfg.flop_rate,
        inp.cfg.flop_burst,
        inp.cfg.mem_rate,
        inp.cfg.mem_burst,
        int(inp.power_off_req),
        int(inp.resume_req),
        int(inp.op_valid),
        inp.op_prec,
        inp.op_flops,
        inp.op_bytes,
    )
    for name, value in zip(PORTS, values, strict=True):
        sim.poke(name, value)


def _observe(sim: CxxrtlSimulator) -> tuple[int, ...]:
    return tuple(
        sim.peek(n)
        for n in (
            "op_grant",
            "op_stall",
            "op_reject",
            "power_enable",
            "configured",
            "powered_off",
            "violation_count",
            "off_cycles",
            "flop_tokens",
            "mem_tokens",
        )
    )


def _expected(model: OpLimitsGateModel, inp: OpInputs) -> tuple[int, ...]:
    o = model.outputs(inp)
    return (
        int(o.grant),
        int(o.stall),
        int(o.reject),
        int(o.power_enable),
        int(o.configured),
        int(o.powered_off),
        o.violation_count,
        o.off_cycles,
        o.flop_tokens,
        o.mem_tokens,
    )


def _random_inputs(rng: random.Random, cfg: RtlConfig, phase: int) -> OpInputs:
    return OpInputs(
        cfg_valid=phase >= 5 and rng.random() < 0.5,
        cfg=cfg,
        power_off_req=rng.random() < 0.01,
        resume_req=rng.random() < 0.05,
        op_valid=rng.random() < 0.7,
        op_prec=rng.randrange(8),
        op_flops=rng.choice((0, 1, 7, rng.randrange(1 << 16))),
        op_bytes=rng.choice((0, 3, rng.randrange(1 << 12))),
    )


@pytest.mark.rtl
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_op_limits_gate_rtl_matches_the_twin_cycle_by_cycle(op_library: Path, seed: int) -> None:
    rng = random.Random(seed)
    cfg = RtlConfig(
        prec_mask=rng.randrange(1, 256),
        flop_rate=rng.randrange(1, 1 << 22),
        flop_burst=rng.randrange(1 << 20, 1 << 30),
        mem_rate=rng.randrange(1, 1 << 21),
        mem_burst=rng.randrange(1 << 18, 1 << 29),
    )
    model = OpLimitsGateModel()
    grants = offs = 0
    with CxxrtlSimulator(op_library) as sim:
        _power_up(sim)
        for cycle in range(3_000):
            inp = _random_inputs(rng, cfg, cycle)
            in_reset = cycle > 100 and rng.random() < 0.004
            _poke(sim, inp)
            sim.poke("rst_n", int(not in_reset))
            sim.step()
            if in_reset:
                # CXXRTL applies the asynchronous functional reset at once, the twin at the edge; the
                # always-on order latch keeps sampling power_off_req / resume_req in both.
                sim.tick()
                model.reset(power_off_req=inp.power_off_req, resume_req=inp.resume_req)
                continue
            assert _observe(sim) == _expected(model, inp), f"seed {seed} cycle {cycle}"
            out = model.step(inp)
            grants += int(out.grant)
            offs += int(out.powered_off)
            if out.powered_off:
                assert not out.grant and not out.power_enable
            if out.power_enable:
                assert out.configured
            sim.tick()
    assert grants > 0 and offs > 0  # both regimes were exercised


def _power_up(sim: CxxrtlSimulator) -> None:
    """Battery connection (always-on reset) and power-on reset."""
    _poke(sim, OpInputs())
    sim.poke("aon_rst_n", 0)
    sim.poke("rst_n", 0)
    sim.tick(2)
    sim.poke("aon_rst_n", 1)
    sim.poke("rst_n", 1)
    sim.step()


def _cycle(sim: CxxrtlSimulator, inp: OpInputs, *, rst_n: bool = True) -> None:
    _poke(sim, inp)
    sim.poke("rst_n", int(rst_n))
    sim.tick()
    _poke(sim, OpInputs())
    sim.poke("rst_n", 1)
    sim.step()


@pytest.mark.rtl
@pytest.mark.parametrize("ordered_during_reset", [False, True])
def test_power_off_survives_functional_resets_and_power_needs_a_configuration(
    op_library: Path, ordered_during_reset: bool
) -> None:
    """Gate 3 finding 9: power_enable stays low until the gate is configured; a power-off order (even one
    raised while the functional reset is asserted) is held in the always-on latch, so a reset brings the gate
    back to PO_OFF — only an authenticated resume lifts it."""
    cfg = RtlConfig(
        prec_mask=0xFF, flop_rate=1 << 12, flop_burst=1 << 24, mem_rate=1 << 12, mem_burst=1 << 24
    )
    with CxxrtlSimulator(op_library) as sim:
        _power_up(sim)
        assert (sim.peek("power_enable"), sim.peek("configured")) == (0, 0)  # unconfigured: no power
        _cycle(sim, OpInputs(cfg_valid=True, cfg=cfg))
        assert sim.peek("power_enable") == 1
        _cycle(sim, OpInputs(power_off_req=True), rst_n=not ordered_during_reset)
        if not ordered_during_reset:
            _cycle(sim, OpInputs(), rst_n=False)  # a functional reset right after the order
        assert (sim.peek("powered_off"), sim.peek("power_enable")) == (1, 0)
        for _ in range(3):  # re-configuring after the reset changes nothing: still off, nothing granted
            _poke(sim, OpInputs(cfg_valid=True, cfg=cfg, op_valid=True, op_prec=1, op_flops=1, op_bytes=1))
            sim.step()
            assert (sim.peek("powered_off"), sim.peek("power_enable"), sim.peek("op_grant")) == (1, 0, 0)
            assert sim.peek("op_reject") == 1
            sim.tick()
        _cycle(sim, OpInputs(resume_req=True))  # the processor verified a resume order
        assert sim.peek("powered_off") == 0 and sim.peek("power_enable") == 0  # resumed, not yet configured
        _cycle(sim, OpInputs(cfg_valid=True, cfg=cfg))
        assert sim.peek("power_enable") == 1
