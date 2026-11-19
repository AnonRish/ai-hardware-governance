"""RTL co-simulation of the FlexHEG zeroization FSM and the anti-rollback monotonic counter.

Adversarial checklist items exercised in hardware:
  #3 missed "continue" heartbeats or any tamper-sensor trip -> same-cycle interlock drop, key
     zeroization, fuse-backed brick that survives power cycling;
  #5 firmware/policy rollback -> rejected by the OTP monotonic counter (which survives reset).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from hwgov.eda.manifest import rtl_top
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model

pytestmark = pytest.mark.rtl

Z_BOOT, Z_PROVISION, Z_ARMED, Z_BRICKED = range(4)
SENSORS = ("mesh_ok", "lid_closed", "light_dark", "temp_ok", "volt_ok", "battery_ok", "main_power_ok")
WDT = 64
KEYS = [0x1111_0000 + i for i in range(8)]


@pytest.fixture(scope="module")
def zeroize_library() -> Path:
    return build_cxxrtl_model(
        "flexheg_zeroize_fsm", rtl_top("flexheg_zeroize_fsm").paths(), parameters={"WDT_CYCLES": WDT}
    )


@pytest.fixture(scope="module")
def counter_library() -> Path:
    return build_cxxrtl_model("monotonic_counter", rtl_top("monotonic_counter").paths())


def _healthy(sim: CxxrtlSimulator) -> None:
    for name in SENSORS:
        sim.poke(name, 1)


def _power_on(sim: CxxrtlSimulator, brick_fuse: int = 0) -> None:
    for name in ("hb_kick", "arm", "key_we", "key_waddr", "key_wdata", "key_raddr"):
        sim.poke(name, 0)
    sim.poke("brick_fuse_in", brick_fuse)
    _healthy(sim)
    sim.poke("rst_n", 0)
    sim.tick(2)
    sim.poke("rst_n", 1)
    sim.tick(2)  # BOOT senses the fuse


def _provision_and_arm(sim: CxxrtlSimulator) -> None:
    assert sim.peek("state_o") == Z_PROVISION
    for addr, word in enumerate(KEYS):
        sim.poke("key_we", 1)
        sim.poke("key_waddr", addr)
        sim.poke("key_wdata", word)
        sim.tick()
    sim.poke("key_we", 0)
    sim.poke("arm", 1)
    sim.tick()
    sim.poke("arm", 0)
    assert sim.peek("state_o") == Z_ARMED


@pytest.fixture
def armed(zeroize_library: Path) -> Iterator[CxxrtlSimulator]:
    with CxxrtlSimulator(zeroize_library) as sim:
        _power_on(sim)
        _provision_and_arm(sim)
        yield sim


def _read_key(sim: CxxrtlSimulator, addr: int) -> int:
    sim.poke("key_raddr", addr)
    sim.step()
    return sim.peek("key_rdata")


def test_armed_device_serves_keys_and_enables_accelerator(armed: CxxrtlSimulator) -> None:
    assert armed.peek("accel_enable") == 1
    assert [_read_key(armed, a) for a in range(8)] == KEYS


def test_heartbeat_kicks_keep_device_alive(armed: CxxrtlSimulator) -> None:
    for _ in range(10):
        armed.tick(WDT // 2)
        armed.poke("hb_kick", 1)
        armed.tick()
        armed.poke("hb_kick", 0)
        assert armed.peek("state_o") == Z_ARMED and armed.peek("accel_enable") == 1


def test_missed_heartbeat_quorum_bricks_and_zeroizes(armed: CxxrtlSimulator) -> None:
    """Adversarial #3: without a verified 'continue' kick the watchdog expires -> brick."""
    armed.tick(WDT + 2)
    assert armed.peek("state_o") == Z_BRICKED
    assert armed.peek("accel_enable") == 0
    assert armed.peek("keys_zero") == 1
    assert all(_read_key(armed, a) == 0 for a in range(8))
    assert armed.peek("brick_fuse_burn") == 1
    assert armed.peek("cause_o") & 0x80
    # A late heartbeat cannot revive a bricked device.
    armed.poke("hb_kick", 1)
    armed.tick(5)
    assert armed.peek("state_o") == Z_BRICKED


@pytest.mark.parametrize(("sensor", "cause_bit"), [(s, i) for i, s in enumerate(SENSORS[:6])])
def test_any_tamper_trip_drops_interlock_same_cycle(
    armed: CxxrtlSimulator, sensor: str, cause_bit: int
) -> None:
    armed.poke(sensor, 0)
    armed.step()  # combinational: interlock and key port react before the next clock edge
    assert armed.peek("accel_enable") == 0
    assert _read_key(armed, 3) == 0
    armed.tick()
    armed.poke(sensor, 1)  # restoring the sensor does not help
    armed.tick(3)
    assert armed.peek("state_o") == Z_BRICKED and armed.peek("keys_zero") == 1
    assert armed.peek("cause_o") >> cause_bit & 1


def test_main_power_loss_is_tolerated_only_on_healthy_battery(armed: CxxrtlSimulator) -> None:
    armed.poke("main_power_ok", 0)  # battery takes over: still monitored, still armed
    armed.tick(3)
    assert armed.peek("state_o") == Z_ARMED
    armed.poke("battery_ok", 0)  # now nothing can guarantee monitoring
    armed.tick()
    assert armed.peek("state_o") == Z_BRICKED
    assert armed.peek("cause_o") & (1 << 6) and armed.peek("cause_o") & (1 << 5)


def test_burned_brick_fuse_survives_power_cycle(zeroize_library: Path) -> None:
    with CxxrtlSimulator(zeroize_library) as sim:
        _power_on(sim, brick_fuse=1)
        assert sim.peek("state_o") == Z_BRICKED
        sim.poke("arm", 1)
        sim.tick(3)
        assert sim.peek("state_o") == Z_BRICKED and sim.peek("accel_enable") == 0


def test_arming_refused_with_open_enclosure_and_keys_frozen_after_arming(zeroize_library: Path) -> None:
    with CxxrtlSimulator(zeroize_library) as sim:
        _power_on(sim)
        sim.poke("lid_closed", 0)
        sim.poke("arm", 1)
        sim.tick(2)
        assert sim.peek("state_o") == Z_PROVISION
        sim.poke("lid_closed", 1)
        sim.tick()
        sim.poke("arm", 0)
        assert sim.peek("state_o") == Z_ARMED
        sim.poke("key_we", 1)
        sim.poke("key_waddr", 0)
        sim.poke("key_wdata", 0xDEADBEEF)
        sim.tick()
        sim.poke("key_we", 0)
        assert _read_key(sim, 0) == 0  # never provisioned, and not writable once armed


# --- monotonic counter ---------------------------------------------------------------------------


def _request(sim: CxxrtlSimulator, version: int) -> tuple[int, int]:
    sim.poke("req_valid", 1)
    sim.poke("req_version", version)
    sim.tick()
    sim.poke("req_valid", 0)
    result = (sim.peek("accept"), sim.peek("reject"))
    sim.tick()
    return result


@pytest.fixture
def counter(counter_library: Path) -> Iterator[CxxrtlSimulator]:
    with CxxrtlSimulator(counter_library) as sim:
        sim.poke("req_valid", 0)
        sim.poke("fuse_init", 0)
        sim.poke("fuse_sense", 1)
        sim.poke("rst_n", 0)
        sim.tick()
        sim.poke("fuse_sense", 0)
        sim.poke("rst_n", 1)
        sim.tick()
        yield sim


def test_versions_advance_and_rollback_is_rejected(counter: CxxrtlSimulator) -> None:
    """Adversarial #5: once version 5 is installed, versions 0..4 are rejected forever."""
    assert _request(counter, 3) == (1, 0)
    assert counter.peek("counter") == 3
    assert _request(counter, 5) == (1, 0)
    for old in range(5):
        assert _request(counter, old) == (0, 1), old
    assert _request(counter, 5) == (1, 0)  # re-presenting the current version is fine
    assert counter.peek("counter") == 5
    assert counter.peek("fuses") == 0b11111


def test_fuses_survive_reset_and_cannot_heal(counter: CxxrtlSimulator) -> None:
    assert _request(counter, 7) == (1, 0)
    counter.poke("rst_n", 0)
    counter.tick(2)
    counter.poke("rst_n", 1)
    counter.tick()
    assert counter.peek("counter") == 7
    assert _request(counter, 6) == (0, 1)


def test_malformed_sensed_fuses_normalize_upward(counter: CxxrtlSimulator) -> None:
    counter.poke("fuse_init", 0b1010_0000)  # highest burned fuse is #7
    counter.poke("fuse_sense", 1)
    counter.tick()
    counter.poke("fuse_sense", 0)
    assert counter.peek("fuses") == 0xFF and counter.peek("counter") == 8
    assert _request(counter, 7) == (0, 1)


def test_out_of_range_version_rejected(counter: CxxrtlSimulator) -> None:
    assert _request(counter, 33) == (0, 1)
    assert _request(counter, 32) == (1, 0)
    assert counter.peek("fuses") == 0xFFFF_FFFF
