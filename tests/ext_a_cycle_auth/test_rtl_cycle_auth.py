"""RTL co-simulation of the Annex C cycle-lease gate and the VCAD telemetry (CXXRTL, bit-exact twins).

Adversarial checklist items exercised in hardware:
  #10 exact-cycle stall with zero trailing ops, anti-replay, wrong target chip, renewal recovery; a MAC
      computation abandoned by an over-long or aborted message never validates the next message;
  #11 physical tamper latches the fuse irreversibly (across resets) while expiry / suspension stay reversible;
  #15 (hardware half) underutilised cores are never metered as whole-chip idle;
  #19 (hardware half) an exhausted capabilities quota or a young checkpoint stalls capabilities work while
      external inference continues;
  #23 golden ACG1 messages from Python verify bit-for-bit in silicon, and silicon RCP1 tags equal Python's
      HMAC over the same (randomised) meter snapshot (the golden RCP1 receipt is replayed by the Rust test).
"""

from __future__ import annotations

import hashlib
import json
import random
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from hwgov.annexc.gate_model import (
    CoreInputs,
    CycleLeaseCoreModel,
    GateState,
    ParsedLease,
    Reject,
    VcadMeterModel,
)
from hwgov.annexc.lease import Lease, Receipt, gate_message, mask_of, receipt_tag
from hwgov.annexc.schema import EnforcementMode, KeyProfile, LagPolicy, WorkloadClass
from hwgov.eda.manifest import rtl_top
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model, repo_root
from tests.ext_a_cycle_auth.gate_driver import GATE_AUTH, GATE_FUSED, GATE_STALLED, GateDriver

pytestmark = pytest.mark.rtl

CHIP = hashlib.sha256(b"hwgov-test:chip").digest()
OTHER_CHIP = hashlib.sha256(b"hwgov-test:other-chip").digest()
K_GATE = hashlib.sha256(b"hwgov-test:k-gate").digest()
K_TEL = hashlib.sha256(b"hwgov-test:k-tel").digest()
CLEARED = hashlib.sha256(b"hwgov-test:checkpoint-cleared").digest()
YOUNG = hashlib.sha256(b"hwgov-test:checkpoint-young").digest()
NOT_AFTER = 2**40  # the gate only authenticates not_after; the firmware checks it against its clock
AGENCY = int(KeyProfile.INTERNATIONAL_AGENCY)
VCAD = int(EnforcementMode.VCAD_QUOTA_GATED)
ANNEX_C = int(EnforcementMode.ANNEX_C_CYCLE_LEASE)
EXT, CAP, SAFETY = (
    int(WorkloadClass.EXTERNAL_INFERENCE),
    int(WorkloadClass.CAPABILITIES_RND),
    int(WorkloadClass.NON_CAP_SAFETY_RND),
)


@pytest.fixture(scope="module")
def gate_library() -> Path:
    return build_cxxrtl_model("cycle_auth_gate", rtl_top("cycle_auth_gate").paths())


@pytest.fixture(scope="module")
def core_library() -> Path:
    return build_cxxrtl_model("cycle_lease_core", rtl_top("cycle_lease_core").paths())


@pytest.fixture(scope="module")
def telemetry_library() -> Path:
    return build_cxxrtl_model(
        "vcad_hw_telemetry", rtl_top("vcad_hw_telemetry").paths(), parameters={"MIN_IDLE_WINDOW": 4}
    )


def _mode1(auth_id: int, cycles: int, chip: bytes = CHIP) -> bytes:
    lease = Lease.annex_c(chip, auth_id, cycles, KeyProfile.INTERNATIONAL_AGENCY, not_after=NOT_AFTER)
    return gate_message(lease.body(), K_GATE)


def _vcad(auth_id: int, cycles: int, quota: int, mask: int, lag: LagPolicy = LagPolicy.NONE) -> bytes:
    lease = Lease(
        CHIP,
        auth_id,
        KeyProfile.INTERNATIONAL_AGENCY,
        EnforcementMode.VCAD_QUOTA_GATED,
        mask,
        lag,
        cycles,
        quota,
        CLEARED,
        1,
        1,
        NOT_AFTER,
    )
    return gate_message(lease.body(), K_GATE)


def _gate(sim: CxxrtlSimulator, mode: int = ANNEX_C) -> GateDriver:
    drv = GateDriver(sim, chip_id=CHIP, profile=AGENCY, mode=mode)
    drv.power_on()
    drv.load_keys(K_GATE)
    assert drv.state() == GATE_STALLED
    return drv


@pytest.fixture
def gate(gate_library: Path) -> Iterator[GateDriver]:
    with CxxrtlSimulator(gate_library) as sim:
        yield _gate(sim)


def _enabled_trace(drv: GateDriver, cycles: int) -> list[int]:
    trace = []
    for _ in range(cycles):
        drv.tick()
        trace.append(int(drv.sim.peek("compute_en")))
    return trace


# --- #10 exact-cycle authorization -----------------------------------------------------------------------


@pytest.mark.parametrize("n", [1, 2, 37])
def test_exact_cycle_stall_with_zero_trailing_ops(gate: GateDriver, n: int) -> None:
    """A lease of N cycles enables compute for exactly N consecutive cycles; cycle N+1 is stalled."""
    result = gate.send(_mode1(auth_id=10 + n, cycles=n))
    assert result.accepted
    trace = _enabled_trace(gate, n + 20)
    assert trace == [1] * n + [0] * 20
    assert gate.sim.peek("remaining_cycles") == 0
    assert gate.state() == GATE_STALLED  # reversible: not fused
    assert gate.sim.peek("tamper_fused") == 0


def test_replay_wrong_chip_bad_mac_rejected_and_renewal_recovers(gate: GateDriver) -> None:
    assert gate.send(_mode1(5, 8)).accepted
    assert sum(_enabled_trace(gate, 12)) == 8
    replay = gate.send(_mode1(5, 8))
    assert (replay.accepted, replay.reason) == (False, Reject.REPLAY)
    older = gate.send(_mode1(4, 8))  # inside the window, never used: still fresh
    assert older.accepted
    assert sum(_enabled_trace(gate, 12)) == 8
    wrong_chip = gate.send(_mode1(6, 8, chip=OTHER_CHIP))
    assert (wrong_chip.accepted, wrong_chip.reason) == (False, Reject.CHIP)
    forged = bytearray(_mode1(7, 8))
    forged[52 + 7] ^= 0x01  # tamper with allowed_cycles inside the MACed body
    bad = gate.send(bytes(forged))
    assert (bad.accepted, bad.reason) == (False, Reject.TAG)
    short = gate.send(_mode1(8, 8)[:-1])
    assert (short.accepted, short.reason) == (False, Reject.FORMAT)
    # Clean renewal: the stalled gate resumes for exactly the new lease's cycles.
    assert gate.state() == GATE_STALLED
    assert gate.send(_mode1(9, 5)).accepted
    assert sum(_enabled_trace(gate, 10)) == 5


def test_renewal_while_running_replaces_the_lease(gate: GateDriver) -> None:
    assert gate.send(_mode1(20, 5_000)).accepted
    gate.tick(100)
    assert gate.state() == GATE_AUTH and gate.sim.peek("compute_en") == 1
    # The running lease keeps computing while the renewal is verified; then exactly 30 more cycles.
    assert gate.send(_mode1(21, 30)).accepted
    assert sum(_enabled_trace(gate, 40)) == 30


def test_legacy_mode_and_profile_mismatch_never_authorize(gate_library: Path) -> None:
    with CxxrtlSimulator(gate_library) as sim:
        legacy = GateDriver(sim, chip_id=CHIP, profile=AGENCY, mode=int(EnforcementMode.LEGACY_QUORUM_BRICK))
        legacy.power_on()
        legacy.load_keys(K_GATE)
        assert legacy.send(_mode1(1, 10)).reason == Reject.MODE
    with CxxrtlSimulator(gate_library) as sim:
        domestic = GateDriver(sim, chip_id=CHIP, profile=int(KeyProfile.DOMESTIC_STATE), mode=ANNEX_C)
        domestic.power_on()
        domestic.load_keys(K_GATE)
        assert domestic.send(_mode1(1, 10)).reason == Reject.PROFILE
        assert sum(_enabled_trace(domestic, 20)) == 0


def test_key_cannot_be_loaded_after_lock_and_zero_key_never_locks(gate_library: Path) -> None:
    with CxxrtlSimulator(gate_library) as sim:
        drv = GateDriver(sim, chip_id=CHIP, profile=AGENCY, mode=ANNEX_C)
        drv.power_on()
        drv.load_keys(bytes(32))  # an all-zero key must not leave KEYLOAD
        assert drv.state() == 1
        drv.load_keys(K_GATE)
        assert drv.state() == GATE_STALLED
        # Attempted re-keying after lock is ignored: a lease MACed under the attacker's key fails.
        attacker = hashlib.sha256(b"attacker").digest()
        drv.load_keys(attacker, lock=False)
        lease = Lease.annex_c(CHIP, 3, 10, KeyProfile.INTERNATIONAL_AGENCY, not_after=NOT_AFTER)
        assert drv.send(gate_message(lease.body(), attacker)).reason == Reject.TAG


def _ruleset_lease(auth_id: int, ruleset: int) -> bytes:
    lease = Lease.annex_c(
        CHIP, auth_id, 4, KeyProfile.INTERNATIONAL_AGENCY, not_after=NOT_AFTER, ruleset_version=ruleset
    )
    return gate_message(lease.body(), K_GATE)


def test_gate_refuses_to_lock_until_the_persisted_floors_are_restored(gate_library: Path) -> None:
    """Gate 3 finding 2 (gate half): after a reset the guarantee processor must restore its persisted replay
    and ruleset floors before key_lock; a forgotten restore fails closed, a restored one refuses every lease
    at or below the replay floor and every ruleset below the ruleset floor."""
    with CxxrtlSimulator(gate_library) as sim:
        drv = GateDriver(sim, chip_id=CHIP, profile=AGENCY, mode=ANNEX_C)
        drv.power_on()
        drv.load_keys(K_GATE, floor=None)  # key and lock, but no floor write
        assert drv.state() == 1 and sim.peek("keyload_open") == 1
        drv.load_keys(K_GATE, floor=500, ruleset_floor=3)
        assert drv.state() == GATE_STALLED
        assert (sim.peek("replay_hwm"), sim.peek("ruleset_version")) == (500, 3)
        for auth_id in (500, 499, 437, 1):  # inside and below the window: all treated as used
            assert drv.send(_ruleset_lease(auth_id, 3)).reason == Reject.REPLAY, auth_id
        assert drv.send(_ruleset_lease(501, 2)).reason == Reject.RULESET
        assert drv.send(_ruleset_lease(502, 3)).accepted
        assert sum(_enabled_trace(drv, 8)) == 4
        # A functional reset clears the gate; the processor restores its persisted floor (now 502) again.
        drv.power_on()
        assert sim.peek("replay_hwm") == 0 and drv.state() == 1
        drv.load_keys(K_GATE, floor=502, ruleset_floor=3)
        assert drv.send(_ruleset_lease(502, 3)).reason == Reject.REPLAY
        assert drv.send(_ruleset_lease(503, 3)).accepted


# --- #10 MAC freshness: an abandoned MAC computation never validates the next message -------------------
#
# Gate 3 audit finding 1. The receiver's HMAC engine keeps computing after the receiver has given up on a
# message (over-long framing, or an abort in the tag / wait phase) and pulses `done` some cycles later. If
# that pulse lands in the cycle in which the next message starts, it must not count for the new message
# (otherwise the receiver compares the new tag with the all-zero output of a busy engine). The internal
# receiver signals are read only to line the attack up exactly and to prove the timing was hit.

R_IDLE, R_START, R_TAG, R_WAIT = 0, 1, 3, 4  # acg1_receiver state encoding


class _WatchedGate(GateDriver):
    """Gate driver that counts cycles in which the receiver starts a message while a MAC completes."""

    def __init__(self, sim: CxxrtlSimulator) -> None:
        super().__init__(sim, chip_id=CHIP, profile=AGENCY, mode=ANNEX_C)
        self.stale_starts = 0

    def _sample(self) -> None:
        super()._sample()
        if self.sim.peek("u_rx state_q") == R_START and self.sim.peek("u_rx mac_done"):
            self.stale_starts += 1


def _watched(sim: CxxrtlSimulator) -> _WatchedGate:
    drv = _WatchedGate(sim)
    drv.power_on()
    drv.load_keys(K_GATE)
    return drv


def _stream_and_suspend(drv: GateDriver, message: bytes, at_state: int, at_byte: int | None = None) -> None:
    """Stream ``message``; pulse ``suspend_req`` for one cycle as soon as the receiver is in ``at_state``
    (and, if given, byte ``at_byte`` is on the bus). Returns once the receiver is idle again."""
    sim = drv.sim
    drv.strobes.clear()
    index, pulsed = 0, False
    for _ in range(10_000):
        streaming = index < len(message)
        pulse = (
            not pulsed
            and sim.peek("u_rx state_q") == at_state
            and (at_byte is None or (streaming and index == at_byte))
        )
        pulsed |= pulse
        sim.poke("suspend_req", int(pulse))
        sim.poke("ls_valid", int(streaming))
        sim.poke("ls_byte", message[index] if streaming else 0)
        sim.poke("ls_last", int(streaming and index == len(message) - 1))
        sim.step()
        taken = streaming and sim.peek("ls_ready") == 1
        drv.tick()
        index += int(taken)
        if pulsed and index == len(message) and sim.peek("u_rx state_q") == R_IDLE:
            for name in ("suspend_req", "ls_valid", "ls_last"):
                sim.poke(name, 0)
            sim.step()
            return
    raise TimeoutError("the receiver never returned to idle")


def _overlong(drv: GateDriver) -> None:
    result = drv.send(_mode1(70, 8) + b"\x00")  # one byte too many: drained, reported as a framing error
    assert (result.accepted, result.reason) == (False, Reject.FORMAT)


def _suspended_in(state: int) -> Callable[[GateDriver], None]:
    def prelude(drv: GateDriver) -> None:
        _stream_and_suspend(drv, _mode1(71, 8), state)
        assert drv.strobes == [] and drv.sim.peek("suspended") == 1

    return prelude


_PRELUDES: dict[str, Callable[[GateDriver], None]] = {
    "overlong_message": _overlong,
    "suspended_in_tag_phase": _suspended_in(R_TAG),
    "suspended_while_waiting_for_the_mac": _suspended_in(R_WAIT),
}


def _zero_tag(message: bytes) -> bytes:
    return message[:-32] + bytes(32)


def _completion_delay(gate_library: Path, prelude: Callable[[GateDriver], None]) -> int:
    """Cycles from the end of ``prelude`` until the abandoned MAC computation pulses done."""
    with CxxrtlSimulator(gate_library) as sim:
        drv = _watched(sim)
        prelude(drv)
        assert sim.peek("u_rx mac_done") == 0
        for waited in range(1, 5_000):
            drv.tick()
            if sim.peek("u_rx mac_done"):
                return waited
    raise AssertionError("the abandoned MAC computation never completed")


@pytest.mark.parametrize("prelude", sorted(_PRELUDES))
def test_abandoned_mac_completion_never_validates_the_next_message(gate_library: Path, prelude: str) -> None:
    """A zero-tag forgery started at, or around, the stale completion is rejected (TAG) and authorizes
    nothing; a genuine lease started exactly at it is still verified by its own MAC and accepted."""
    setup = _PRELUDES[prelude]
    delay = _completion_delay(gate_library, setup)
    hits = 0
    for delta in range(-2, 3):
        with CxxrtlSimulator(gate_library) as sim:
            drv = _watched(sim)
            setup(drv)
            drv.tick(delay - 1 + delta)  # the forged message's start cycle is `delay + delta`
            result = drv.send(_zero_tag(_mode1(80 + delta, 1_000)))
            hits += drv.stale_starts
            assert (result.accepted, result.reason) == (False, Reject.TAG), f"delta {delta}"
            assert sum(_enabled_trace(drv, 20)) == 0
            if prelude != "overlong_message":
                assert sim.peek("suspended") == 1  # the forgery did not lift the suspension either
    assert hits == 1  # exactly one alignment put the stale completion in the new message's start cycle
    with CxxrtlSimulator(gate_library) as sim:
        drv = _watched(sim)
        setup(drv)
        drv.tick(delay - 1)
        result = drv.send(_mode1(90, 6))
        assert drv.stale_starts == 1
        assert result.accepted
        assert sum(_enabled_trace(drv, 12)) == 6


def test_abort_on_the_last_tag_byte_does_not_swallow_the_next_message(gate_library: Path) -> None:
    """An abort in the cycle that carries the final byte must not leave the receiver draining: the next
    message is received normally (found while fixing audit finding 1)."""
    with CxxrtlSimulator(gate_library) as sim:
        drv = _watched(sim)
        message = _mode1(95, 8)
        _stream_and_suspend(drv, message, R_TAG, at_byte=len(message) - 1)
        assert drv.strobes == [] and sim.peek("suspended") == 1
        assert drv.send(_mode1(96, 4)).accepted
        assert sum(_enabled_trace(drv, 8)) == 4


# --- #11 tamper fuse vs reversible suspension ------------------------------------------------------------


def test_suspension_is_reversible_and_never_touches_the_fuse(gate: GateDriver) -> None:
    assert gate.send(_mode1(30, 1_000)).accepted
    gate.tick(10)
    gate.sim.poke("suspend_req", 1)
    gate.tick()  # sampled at this edge: no authorization from the next cycle on
    gate.sim.poke("suspend_req", 0)
    assert gate.sim.peek("compute_en") == 0 and gate.sim.peek("suspended") == 1
    assert sum(_enabled_trace(gate, 50)) == 0
    assert gate.sim.peek("tamper_fused") == 0 and gate.sim.peek("tamper_fuse_burn") == 0
    assert gate.state() == GATE_STALLED
    # Art. 6.3: a fresh lease lifts the suspension.
    assert gate.send(_mode1(31, 12)).accepted
    assert sum(_enabled_trace(gate, 20)) == 12
    assert gate.sim.peek("suspended") == 0


def test_tamper_fuses_irreversibly_and_survives_reset(gate_library: Path) -> None:
    with CxxrtlSimulator(gate_library) as sim:
        drv = _gate(sim)
        assert drv.send(_mode1(40, 10_000)).accepted
        drv.tick(5)
        assert sim.peek("compute_en") == 1
        sim.poke("tamper_trip", 1)
        sim.step()  # combinational: compute stops in the same cycle
        assert sim.peek("compute_en") == 0 and sim.peek("key_zeroize") == 1
        drv.tick()
        sim.poke("tamper_trip", 0)  # restoring the sensor does not help
        drv.tick(3)
        assert drv.state() == GATE_FUSED
        assert (
            sim.peek("tamper_fused") == 1 and sim.peek("tamper_fuse_burn") == 1 and sim.peek("fw_wipe") == 1
        )
        assert drv.fuse  # the physical fuse is burned
        # Power cycle: the burned fuse is sensed at boot; no lease can ever authorize again.
        drv.power_on()
        assert drv.state() == GATE_FUSED
        drv.load_keys(K_GATE)
        drv.strobes.clear()
        msg = _mode1(41, 10)
        for index, byte in enumerate(msg):  # the stream is drained, never accepted
            sim.poke("ls_valid", 1)
            sim.poke("ls_byte", byte)
            sim.poke("ls_last", int(index == len(msg) - 1))
            drv.tick()
        sim.poke("ls_valid", 0)
        sim.poke("ls_last", 0)
        drv.tick(400)
        assert drv.enabled_cycles == 5  # only the cycles before the tamper
        assert drv.strobes == []
        assert drv.state() == GATE_FUSED


@pytest.mark.parametrize("timing", ["while_reset_is_asserted", "pulse_then_immediate_reset"])
def test_tamper_latch_is_not_withdrawn_by_a_functional_reset(gate_library: Path, timing: str) -> None:
    """Gate 3 finding 8: the tamper latch / burn request lives in the always-on domain, so a tamper sampled
    while the functional reset is asserted, or a one-cycle pulse followed at once by a reset, still burns the
    fuse and fuses the gate for good."""
    with CxxrtlSimulator(gate_library) as sim:
        drv = _gate(sim)
        assert drv.send(_mode1(42, 10_000)).accepted
        drv.tick(3)
        if timing == "while_reset_is_asserted":
            sim.poke("rst_n", 0)
            sim.poke("tamper_trip", 1)
            drv.tick()
            sim.poke("tamper_trip", 0)
            drv.tick()
        else:
            sim.poke("tamper_trip", 1)
            drv.tick()
            sim.poke("tamper_trip", 0)
            sim.poke("rst_n", 0)
            drv.tick(2)
        sim.poke("rst_n", 1)
        drv.tick(3)
        assert drv.fuse and sim.peek("tamper_fuse_burn") == 1
        assert sim.peek("tamper_fused") == 1 and drv.state() == GATE_FUSED and sim.peek("compute_en") == 0
        drv.power_on()  # main-power cycle: the battery-backed latch and the burned fuse both survive
        drv.load_keys(K_GATE)
        assert drv.state() == GATE_FUSED and sim.peek("compute_en") == 0


# --- #19 quota / mask / deployment-lag gating ------------------------------------------------------------


def test_quota_exhaustion_stalls_capabilities_but_not_serving(gate_library: Path) -> None:
    with CxxrtlSimulator(gate_library) as sim:
        drv = _gate(sim, mode=VCAD)
        mask = mask_of([WorkloadClass.EXTERNAL_INFERENCE, WorkloadClass.CAPABILITIES_RND])
        assert drv.send(_vcad(50, cycles=100, quota=5, mask=mask, lag=LagPolicy.INTERNAL_LAG)).accepted
        drv.tick()
        sim.poke("wl_class", CAP)
        sim.poke("wl_ckpt_digest", int.from_bytes(CLEARED, "big"))
        executed = 0
        for _ in range(12):
            sim.step()
            executed += sim.peek("exec_en")
            drv.tick()
        assert executed == 5
        assert sim.peek("capabilities_quota_cycles") == 0 and sim.peek("cap_compute_en") == 0
        # External inference keeps running, on any checkpoint (external classes are not lagged).
        sim.poke("wl_class", EXT)
        sim.poke("wl_ckpt_digest", int.from_bytes(YOUNG, "big"))
        sim.step()
        assert sim.peek("exec_en") == 1 and sim.peek("compute_en") == 1
        # A masked class (safety R&D was not granted in this lease) never executes.
        sim.poke("wl_class", SAFETY)
        sim.step()
        assert sim.peek("exec_en") == 0


def test_young_checkpoint_is_blocked_for_internal_work(gate_library: Path) -> None:
    with CxxrtlSimulator(gate_library) as sim:
        drv = _gate(sim, mode=VCAD)
        mask = mask_of(
            [
                WorkloadClass.EXTERNAL_INFERENCE,
                WorkloadClass.CAPABILITIES_RND,
                WorkloadClass.NON_CAP_SAFETY_RND,
            ]
        )
        assert drv.send(_vcad(60, 100, 50, mask, LagPolicy.INTERNAL_LAG_SAFETY_CARVEOUT)).accepted
        drv.tick()
        young = int.from_bytes(YOUNG, "big")
        for cls, ckpt, expected in (
            (CAP, young, 0),
            (CAP, int.from_bytes(CLEARED, "big"), 1),
            (SAFETY, young, 1),
            (EXT, young, 1),
        ):
            sim.poke("wl_class", cls)
            sim.poke("wl_ckpt_digest", ckpt)
            sim.step()
            assert sim.peek("exec_en") == expected, (cls, ckpt == young)


# --- #23 golden ACG1 messages -------------------------------------------------------------------------------


def test_golden_acg1_messages_verify_in_silicon(gate_library: Path) -> None:
    doc = json.loads((repo_root() / "specs" / "golden" / "annexc_vectors.json").read_text(encoding="utf-8"))
    chip = bytes.fromhex(doc["kdf"]["device_id"])
    k_gate = bytes.fromhex(doc["kdf"]["k_gate"])
    expected_rtl = {
        "quota_above_cycles": Reject.CYCLES,
        "noncanonical_mode1": Reject.CANONICAL,
        "zero_cycles": Reject.CYCLES,
    }
    checked = 0
    for case in doc["leases"]:
        body = bytes.fromhex(case["body"])
        mode, profile = body[45], body[44]
        with CxxrtlSimulator(gate_library) as sim:
            drv = GateDriver(sim, chip_id=chip, profile=profile, mode=mode, fw_version=5)
            drv.power_on()
            drv.load_keys(k_gate)
            result = drv.send(bytes.fromhex(case["acg1"]))
        if case["name"] in expected_rtl:
            assert (result.accepted, result.reason) == (False, expected_rtl[case["name"]]), case["name"]
        else:
            # Signature checks (e.g. quorum_1_of_3) and the not_after validity (zero_not_after) are the
            # firmware's job — the gate has neither the issuer keys nor a clock; the MAC alone is valid here.
            assert result.accepted, case["name"]
        checked += 1
    assert checked == len(doc["leases"]) >= 8


# --- randomized lockstep: cycle_lease_core vs the Python twin ----------------------------------------


def _poke_core(sim: CxxrtlSimulator, inp: CoreInputs, fuse: bool) -> None:
    rx = inp.rx
    sim.poke("rst_n", int(inp.rst_n))
    sim.poke("aon_rst_n", int(inp.aon_rst_n))
    sim.poke("fuse_sense", int(fuse))
    sim.poke("tamper_trip", int(inp.tamper_trip))
    sim.poke("suspend_req", int(inp.suspend_req))
    sim.poke("wl_valid", int(inp.wl_valid))
    sim.poke("wl_class", inp.wl_class)
    sim.poke("wl_ckpt_digest", int.from_bytes(inp.wl_ckpt, "big"))
    sim.poke("key_nonzero", int(inp.key_nonzero))
    sim.poke("key_lock", int(inp.key_lock))
    sim.poke("floor_we", int(inp.floor_we))
    sim.poke("floor_id", inp.floor_id)
    sim.poke("floor_ruleset", inp.floor_ruleset)
    sim.poke("fw_version_i", inp.fw_version)
    sim.poke("rx_valid", int(rx is not None))
    if rx is not None:
        for name, value in (
            ("rx_format_ok", int(rx.format_ok)),
            ("rx_tag_ok", int(rx.tag_ok)),
            ("rx_chip_id", int.from_bytes(rx.chip_id, "big")),
            ("rx_auth_id", rx.auth_id),
            ("rx_profile", rx.profile),
            ("rx_mode", rx.mode),
            ("rx_mask", rx.mask),
            ("rx_lag", rx.lag),
            ("rx_cycles", rx.cycles),
            ("rx_quota", rx.quota),
            ("rx_ckpt", int.from_bytes(rx.ckpt, "big")),
            ("rx_ruleset", rx.ruleset),
            ("rx_min_fw", rx.min_fw),
        ):
            sim.poke(name, value)


def _random_lease(rng: random.Random) -> ParsedLease:
    cycles = rng.randint(0, 24)
    mode = rng.choice([VCAD, VCAD, VCAD, ANNEX_C, 0])
    mask = 0xFF if mode == ANNEX_C and rng.random() < 0.7 else rng.randint(0, 255)
    quota = cycles if mode == ANNEX_C else rng.randint(0, cycles + 2)
    return ParsedLease(
        format_ok=rng.random() < 0.95,
        tag_ok=rng.random() < 0.95,
        chip_id=CHIP if rng.random() < 0.9 else OTHER_CHIP,
        auth_id=rng.randint(0, 90),
        profile=AGENCY if rng.random() < 0.9 else 1,
        mode=mode,
        mask=mask,
        lag=rng.choice([0, 0, 1, 2, 3, 4]),
        cycles=cycles,
        quota=quota,
        ckpt=CLEARED,
        ruleset=rng.randint(0, 3),
        min_fw=rng.choice([1, 1, 1, 9]),
    )


@pytest.mark.parametrize("seed", [1, 2, 3, 4])
def test_randomized_lockstep_core_matches_twin(core_library: Path, seed: int) -> None:
    rng = random.Random(seed)
    model = CycleLeaseCoreModel(chip_id=CHIP, profile_cfg=AGENCY, mode_cfg=VCAD)
    with CxxrtlSimulator(core_library) as sim:
        sim.poke("chip_id_i", int.from_bytes(CHIP, "big"))
        sim.poke("profile_cfg", AGENCY)
        sim.poke("mode_cfg", VCAD)
        tamper_allowed = seed == 4
        for cycle in range(3_000):
            if cycle < 2:
                inp = CoreInputs(rst_n=False, aon_rst_n=cycle > 0)  # battery connection, then power-on reset
            elif cycle < 4:
                # A lock in the same cycle as the floor write is refused; the next cycle's lock succeeds.
                inp = CoreInputs(key_lock=True, floor_we=cycle == 2, floor_id=3, floor_ruleset=1)
            else:
                inp = CoreInputs(
                    rst_n=rng.random() > 0.002,
                    tamper_trip=tamper_allowed and cycle > 2_500 and rng.random() < 0.01,
                    suspend_req=rng.random() < 0.01,
                    wl_valid=rng.random() < 0.9,
                    wl_class=rng.randint(0, 7),
                    wl_ckpt=CLEARED if rng.random() < 0.7 else YOUNG,
                    rx=_random_lease(rng) if rng.random() < 0.05 else None,
                    key_lock=rng.random() < 0.2,
                    floor_we=rng.random() < 0.05,
                    floor_id=rng.randint(0, 40),
                    floor_ruleset=rng.randint(0, 2),
                    fw_version=rng.choice([1, 5]),
                )
            _poke_core(sim, inp, model.fuse)
            sim.step()
            if not inp.rst_n:
                # CXXRTL applies the asynchronous reset as soon as it is asserted; the twin applies it at the
                # edge. Both are in the reset state after this cycle, so only the in-reset outputs differ.
                sim.tick()
                model.step(inp)
                continue
            expected = model.outputs(inp)
            got = (
                sim.peek("compute_en"),
                sim.peek("class_en"),
                sim.peek("exec_en"),
                sim.peek("cap_compute_en"),
                sim.peek("lease_accept"),
                sim.peek("lease_reject"),
                sim.peek("tamper_fused"),
                sim.peek("state_o"),
                sim.peek("remaining_cycles"),
                sim.peek("capabilities_quota_cycles"),
            )
            want = (
                int(expected.compute_en),
                expected.class_en,
                int(expected.exec_en),
                int(expected.cap_compute_en),
                int(expected.lease_accept),
                int(expected.lease_reject),
                int(expected.tamper_fused),
                int(expected.state),
                expected.remaining,
                expected.quota,
            )
            assert got == want, f"seed {seed} cycle {cycle}: rtl {got} != model {want}"
            assert sim.peek("reject_reason") == model.reason_q
            sim.tick()
            model.step(inp)
        assert model.state in (GateState.STALLED, GateState.AUTH, GateState.FUSED, GateState.KEYLOAD)


# --- #15 hardware idle rule and #23 receipt MAC ------------------------------------------------------


def _tel_reset(sim: CxxrtlSimulator) -> None:
    for name in (
        "compute_en",
        "exec_en",
        "wl_valid",
        "wl_class",
        "core_busy",
        "ckpt_change",
        "rcpt_req",
        "key_we",
        "key_zeroize",
        "rcpt_raddr",
        "authorization_id",
    ):
        sim.poke(name, 0)
    sim.poke("key_open", 1)
    sim.poke("chip_id_i", int.from_bytes(CHIP, "big"))
    sim.poke("ckpt_digest", int.from_bytes(CLEARED, "big"))
    sim.poke("rst_n", 0)
    sim.tick(2)
    sim.poke("rst_n", 1)
    sim.poke("key_we", 1)
    sim.poke("key_wdata", int.from_bytes(K_TEL, "big"))
    sim.poke("wl_valid", 1)  # keep the idle-run counter at zero while the key is loaded
    sim.tick()
    sim.poke("wl_valid", 0)
    sim.poke("key_we", 0)
    sim.poke("key_open", 0)


def _synced_model(sim: CxxrtlSimulator) -> VcadMeterModel:
    """A meter twin starting from the RTL's post-reset readings (the key-load cycle is already metered)."""
    model = VcadMeterModel(min_idle_window=4)
    model.total = sim.peek("total_cycles")
    model.stalled = sim.peek("stalled_cycles")
    return model


def _tel_cycle(
    sim: CxxrtlSimulator, model: VcadMeterModel, *, ce: int, ex: int, wl: int, cls: int, busy: int
) -> None:
    sim.poke("compute_en", ce)
    sim.poke("exec_en", ex)
    sim.poke("wl_valid", wl)
    sim.poke("wl_class", cls)
    sim.poke("core_busy", busy)
    sim.tick()
    model.step(compute_en=bool(ce), exec_en=bool(ex), wl_valid=bool(wl), wl_class=cls, core_busy=busy)


def _meters(sim: CxxrtlSimulator) -> tuple[int, int, int, list[int]]:
    flat = sim.peek("active_cycles_flat")
    return (
        sim.peek("total_cycles"),
        sim.peek("stalled_cycles"),
        sim.peek("whole_chip_idle_cycles"),
        [(flat >> (64 * c)) & ((1 << 64) - 1) for c in range(8)],
    )


def test_underutilised_cores_are_never_metered_idle(telemetry_library: Path) -> None:
    """#15 (hardware): only a fully idle chip, idle for the whole window, earns idle credit."""
    with CxxrtlSimulator(telemetry_library) as sim:
        _tel_reset(sim)
        model = _synced_model(sim)
        assert sim.peek("whole_chip_idle_cycles") == 0
        for _ in range(10):  # whole chip idle for 10 cycles: the first 3 are not credited
            _tel_cycle(sim, model, ce=1, ex=0, wl=0, cls=0, busy=0)
        assert sim.peek("whole_chip_idle_cycles") == 7 == model.idle
        for busy in (0b0001, 0b0010, 0b0100, 0b1000, 0b0011):  # one busy core out of four: never idle
            for _ in range(20):
                _tel_cycle(sim, model, ce=1, ex=1, wl=1, cls=CAP, busy=busy)
        assert sim.peek("whole_chip_idle_cycles") == 7
        for _ in range(10):  # idle gaps shorter than the window, between bursts: never idle
            for _ in range(3):
                _tel_cycle(sim, model, ce=1, ex=0, wl=0, cls=0, busy=0)
            _tel_cycle(sim, model, ce=1, ex=1, wl=1, cls=EXT, busy=1)
        assert sim.peek("whole_chip_idle_cycles") == 7
        for _ in range(10):  # cores idle but an operation is issued every cycle: not idle
            _tel_cycle(sim, model, ce=0, ex=0, wl=1, cls=CAP, busy=0)
        assert sim.peek("whole_chip_idle_cycles") == 7
        total, stalled, idle, active = _meters(sim)
        assert (total, stalled, idle, active) == (model.total, model.stalled, model.idle, model.active)
        assert active[CAP] == 100 and active[EXT] == 10 and sum(active) + idle <= total


def test_randomized_meter_lockstep_and_receipt_mac(telemetry_library: Path) -> None:
    rng = random.Random(11)
    with CxxrtlSimulator(telemetry_library) as sim:
        _tel_reset(sim)
        model = _synced_model(sim)
        for _ in range(4_000):
            ce = int(rng.random() < 0.8)
            busy = rng.choice([0, 0, 0, 1, 3, 15])
            wl = int(rng.random() < 0.5)
            _tel_cycle(
                sim,
                model,
                ce=ce,
                ex=ce & wl & int(rng.random() < 0.9),
                wl=wl,
                cls=rng.randint(0, 7),
                busy=busy,
            )
        total, stalled, idle, active = _meters(sim)
        assert (total, stalled, idle, active) == (model.total, model.stalled, model.idle, model.active)
        assert model.idle > 0 and sum(model.active) > 0
        # Receipt: snapshot -> on-chip HMAC under K_tel; Python recomputes the same tag over the same body.
        sim.poke("authorization_id", 0x0102_0304)
        sim.poke("rcpt_req", 1)
        sim.tick()
        sim.poke("rcpt_req", 0)
        sim.wait_for("rcpt_done", 1, max_cycles=5_000)
        assert sim.peek("rcpt_valid") == 1
        body = bytes(_read_byte(sim, i) for i in range(176))
        tag = sim.peek("rcpt_tag").to_bytes(32, "big")
        assert tag == receipt_tag(K_TEL, body)
        receipt = Receipt.parse(body)
        assert receipt.chip_id == CHIP and receipt.authorization_id == 0x0102_0304
        assert receipt.receipt_seq == 1 and receipt.ckpt_digest == CLEARED
        assert receipt.whole_chip_idle_cycles == idle and list(receipt.active_cycles) == active
        # The snapshot holds the registered meters of the request cycle, i.e. the values read above.
        assert (receipt.total_cycles, receipt.stalled_cycles) == (total, stalled)


def _read_byte(sim: CxxrtlSimulator, index: int) -> int:
    sim.poke("rcpt_raddr", index)
    sim.step()
    return sim.peek("rcpt_rdata")
