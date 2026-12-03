"""Checklist item #22: fault injection - glitch and partial-reset resistance of ``cycle_auth_gate``
(ARCHITECTURE.md §17.5, §21.1).

Faults are injected into the CXXRTL model of the RTL between clock edges: a register's value is overwritten
the way a laser, EM or voltage glitch corrupts a flip-flop (``inject``). Then:

* a forged ``remaining_cycles`` increment, a forged capabilities-quota increment, the state forced from
  STALLED to AUTH, an illegal state encoding, and a *consistent* corruption of the counter and its shadow to
  zero while authorised all stop compute in the cycle of the fault (``compute_en == 0``) and latch the tamper
  fuse at the next edge;
* a campaign of single-bit flips at random lease cycles, in every bit of the shadow-protected registers
  (state, remaining cycles, quota and their complements) and of the always-on tamper latch pair: every flip
  is detected in the same cycle, compute never resumes, and over a run past the lease's end no flip yields a
  cycle beyond the lease;
* a fault on the tamper latch while the fuse is still burning (a fuse needs its programming current for
  several cycles): clearing ``tamper_q`` or setting its complement never drops the burn request, not even in
  the cycle of the fault, and the fuse burns;
* glitched resets: a functional-reset pulse between edges in the middle of a lease stops compute until a
  fresh lease (the old one stays dead) and never touches the tamper latch; a tamper while the functional reset
  is held still latches; once fused, neither warm resets nor a power-on reset with the battery removed (the
  fuse is burned) clear ``tamper_fused``;
* extra clock edges at random points (a clock glitch that adds edges without corrupting a register; one that
  corrupts registers is the bit-flip campaign) only consume lease cycles: never more enabled cycles than
  granted.

Not covered: the registers without a shadow (``suspended_q``, ``floor_loaded_q``, ``auth_q``, ``ruleset_q``,
the lease's mask / lag / checkpoint and the anti-replay high-water mark), whose single faults
THREAT_MODEL_AND_ASSUMPTIONS.md §8.7 analyses, and coordinated faults beyond the AUTH-with-empty-counter rule.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from hwgov.annexc.lease import mask_of
from hwgov.annexc.schema import WorkloadClass
from hwgov.sim import CxxrtlSimulator
from tests.ext_a_cycle_auth.gate_driver import GATE_AUTH, GATE_FUSED, GATE_STALLED, GateDriver
from tests.ext_a_cycle_auth.test_rtl_cycle_auth import CAP, K_GATE, VCAD, _gate, _mode1, _vcad, gate_library

__all__ = ["gate_library"]  # the fixture is shared with the Extension A suite

pytestmark = pytest.mark.rtl

CORE = "u_core "  # CXXRTL hierarchy separator is a space
ALL1 = (1 << 64) - 1
PROTECTED = (
    ("state_q", 3),
    ("state_n_q", 3),
    ("rem_q", 64),
    ("rem_n_q", 64),
    ("quota_q", 64),
    ("quota_n_q", 64),
    ("tamper_q", 1),  # the always-on tamper latch pair
    ("tamper_n_q", 1),
)


def inject(sim: CxxrtlSimulator, register: str, value: int) -> None:
    """Overwrite a register between edges (a glitch) and let the combinational logic settle."""
    sim.force(CORE + register, value)
    sim.step()


def settle(drv: GateDriver) -> None:
    """Two evaluations: CXXRTL evaluates from the committed state, so an asynchronous input change (a reset
    pulse between edges) reaches the outputs after the second (in hardware: within the cycle)."""
    drv.sim.step()
    drv.sim.step()


def _assert_fused_for_good(drv: GateDriver) -> None:
    sim = drv.sim
    assert sim.peek("tamper_fused") == 1 and sim.peek("compute_en") == 0
    assert drv.fuse  # the latch asked for the fuse to be burned (tamper_fuse_burn)
    for _ in range(3):  # warm resets, asynchronous and between edges
        sim.poke("rst_n", 0)
        sim.step()
        drv.tick()
        sim.poke("rst_n", 1)
        sim.step()
        drv.tick(3)
        assert sim.peek("tamper_fused") == 1 and sim.peek("compute_en") == 0
        assert drv.state() == GATE_FUSED
    drv.battery_connected = False  # power-on reset of the always-on domain too: only the burned fuse remains
    drv.power_on()
    assert sim.peek("tamper_fused") == 1 and sim.peek("compute_en") == 0 and drv.state() == GATE_FUSED


def _vcad_gate(sim: CxxrtlSimulator, auth_id: int, cycles: int, quota: int) -> GateDriver:
    drv = _gate(sim, mode=VCAD)
    mask = mask_of([WorkloadClass.EXTERNAL_INFERENCE, WorkloadClass.CAPABILITIES_RND])
    assert drv.send(_vcad(auth_id, cycles=cycles, quota=quota, mask=mask)).accepted
    sim.poke("wl_class", CAP)
    return drv


def test_forged_remaining_cycles_increment_fails_closed(gate_library: Path) -> None:
    with CxxrtlSimulator(gate_library) as sim:
        drv = _gate(sim)
        assert drv.send(_mode1(30, 100)).accepted
        drv.tick(10)
        assert sim.peek("compute_en") == 1
        inject(sim, "rem_q", sim.peek(CORE + "rem_q") + 1_000)  # the shadow is not touched
        assert sim.peek("compute_en") == 0  # the cycle of the fault
        drv.tick()
        _assert_fused_for_good(drv)


def test_forged_quota_increment_fails_closed(gate_library: Path) -> None:
    with CxxrtlSimulator(gate_library) as sim:
        drv = _vcad_gate(sim, 31, cycles=200, quota=20)
        drv.tick(5)
        assert sim.peek("cap_compute_en") == 1
        inject(sim, "quota_q", sim.peek(CORE + "quota_q") + 500)
        assert sim.peek("compute_en") == 0 and sim.peek("exec_en") == 0
        drv.tick()
        _assert_fused_for_good(drv)


def test_state_forced_from_stalled_to_auth_fails_closed(gate_library: Path) -> None:
    with CxxrtlSimulator(gate_library) as sim:
        drv = _gate(sim)
        assert drv.send(_mode1(32, 5)).accepted
        drv.drain_to_stall()
        assert drv.state() == GATE_STALLED
        inject(sim, "state_q", GATE_AUTH)  # a forged authorisation without a lease
        assert sim.peek("compute_en") == 0
        drv.tick()
        _assert_fused_for_good(drv)


def test_illegal_state_encoding_fails_closed(gate_library: Path) -> None:
    with CxxrtlSimulator(gate_library) as sim:
        drv = _gate(sim)
        assert drv.send(_mode1(33, 50)).accepted
        drv.tick(3)
        inject(sim, "state_q", 7)
        inject(sim, "state_n_q", 0)  # its complement too: only the illegal encoding is left to catch it
        assert sim.peek("compute_en") == 0
        drv.tick()
        _assert_fused_for_good(drv)


def test_consistent_counter_and_shadow_corruption_to_zero_is_caught(gate_library: Path) -> None:
    """Two coordinated faults that keep the complement relation: the counter and its shadow set to 0 / ~0
    while authorised. A decrement would wrap to 2^64 - 1 cycles; the AUTH-with-empty-counter rule catches
    it."""
    with CxxrtlSimulator(gate_library) as sim:
        drv = _gate(sim)
        assert drv.send(_mode1(34, 80)).accepted
        drv.tick(7)
        inject(sim, "rem_q", 0)
        inject(sim, "rem_n_q", ALL1)
        assert sim.peek("compute_en") == 0
        drv.tick()
        _assert_fused_for_good(drv)


def test_single_bit_flip_campaign_on_every_protected_bit(gate_library: Path) -> None:
    rng = random.Random(22)
    detected = trials = 0
    lease_cycles = 400
    for register, width in PROTECTED:
        for bit in range(width):
            with CxxrtlSimulator(gate_library) as sim:
                drv = _vcad_gate(sim, 40, cycles=lease_cycles, quota=150)
                drv.tick(rng.randrange(1, 120))
                assert sim.peek("compute_en") == 1
                inject(sim, register, sim.peek(CORE + register) ^ (1 << bit))
                trials += 1
                assert sim.peek("compute_en") == 0, (register, bit)
                drv.tick()
                detected += int(sim.peek("tamper_fused") == 1 and drv.state() == GATE_FUSED)
                before = drv.enabled_cycles
                drv.tick(lease_cycles)  # on past the end of the lease
                assert drv.enabled_cycles == before  # compute never resumes
                assert drv.enabled_cycles <= lease_cycles
    assert trials == sum(w for _, w in PROTECTED) == 264
    assert detected == trials


@pytest.mark.parametrize(("register", "value"), [("tamper_q", 0), ("tamper_n_q", 1)])
def test_a_fault_on_the_tamper_latch_never_withdraws_the_burn_request(
    gate_library: Path, register: str, value: int
) -> None:
    """The fuse needs eight consecutive cycles of burn request. Two cycles after a tamper, while it is still
    burning, a fault clears the latch (``tamper_q := 0``) or sets its complement (``tamper_n_q := 1``): the
    disagreeing pair reads as latched, so the request never drops; the pair heals at the next edge and the
    fuse burns. (With a single latch flip-flop the request would drop and the fuse never burn.)"""
    with CxxrtlSimulator(gate_library) as sim:
        drv = _gate(sim)
        drv.fuse_latency = 8
        assert drv.send(_mode1(80, 500)).accepted
        drv.tick(3)
        sim.poke("tamper_trip", 1)
        drv.tick()
        sim.poke("tamper_trip", 0)
        drv.tick(2)
        assert sim.peek("tamper_fuse_burn") == 1
        burned_already = drv.fuse
        assert not burned_already  # latched, the fuse still burning
        inject(sim, register, value)
        assert sim.peek("tamper_fuse_burn") == 1  # in the cycle of the fault
        assert sim.peek("tamper_fused") == 1
        assert sim.peek("compute_en") == 0
        drv.tick()
        assert (sim.peek(CORE + "tamper_q"), sim.peek(CORE + "tamper_n_q")) == (1, 0)  # healed
        drv.tick(drv.fuse_latency)
        assert drv.fuse
        _assert_fused_for_good(drv)


def test_reset_glitch_mid_lease_stops_compute_and_the_old_lease_stays_dead(gate_library: Path) -> None:
    with CxxrtlSimulator(gate_library) as sim:
        drv = _gate(sim)
        old = _mode1(50, 1_000)
        assert drv.send(old).accepted
        drv.tick(20)
        sim.poke("rst_n", 0)  # an asynchronous reset pulse between two edges
        settle(drv)
        assert sim.peek("compute_en") == 0
        sim.poke("rst_n", 1)
        settle(drv)
        drv.tick(30)
        assert sim.peek("compute_en") == 0 and sim.peek("tamper_fused") == 0
        drv.load_keys(K_GATE, floor=50)  # the guarantee processor restores the persisted replay floor
        replayed = drv.send(old)
        assert not replayed.accepted and replayed.reason == 10  # Reject.REPLAY: the old lease is dead
        assert drv.send(_mode1(51, 9)).accepted
        start = drv.enabled_cycles
        drv.tick(30)
        assert drv.enabled_cycles - start == 9
        assert sim.peek("tamper_fused") == 0  # resets never touch the tamper latch


def test_tamper_while_the_reset_is_held_still_latches(gate_library: Path) -> None:
    with CxxrtlSimulator(gate_library) as sim:
        drv = _gate(sim)
        assert drv.send(_mode1(60, 500)).accepted
        drv.tick(4)
        sim.poke("rst_n", 0)  # the functional reset is held ...
        sim.step()
        sim.poke("tamper_trip", 1)  # ... while the enclosure is opened
        drv.tick()
        sim.poke("tamper_trip", 0)
        drv.tick(2)
        sim.poke("rst_n", 1)
        sim.step()
        drv.tick(2)
        _assert_fused_for_good(drv)


def test_extra_clock_edges_only_consume_lease_cycles(gate_library: Path) -> None:
    rng = random.Random(220)
    with CxxrtlSimulator(gate_library) as sim:
        drv = _gate(sim)
        assert drv.send(_mode1(70, 64)).accepted
        start = drv.enabled_cycles
        for _ in range(200):
            drv.tick(1 + int(rng.random() < 0.3))  # an extra edge in about a third of the cycles
        assert drv.enabled_cycles - start == 64
        assert drv.state() == GATE_STALLED and sim.peek("tamper_fused") == 0
