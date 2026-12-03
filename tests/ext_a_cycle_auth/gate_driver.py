"""Cycle-level driver for the cycle_auth_gate / cycle_guard_top / awic_leased_top CXXRTL models.

Conventions (CXXRTL harness, ``hwgov.sim.cxxrtl``): ``tick()`` produces one full clock cycle and leaves the
model settled *after* the rising edge, so every value read after a tick is that cycle's value.
``lease_accept`` / ``lease_reject`` are combinational strobes valid in the cycle the receiver reports a
message; the driver samples them after every tick. The physical tamper fuse is modelled here as in the
formal environment: once ``tamper_fuse_burn`` has been seen high (for ``fuse_latency`` consecutive cycles: a
real fuse needs its programming current for a while; 1 by default, as in the formal model), ``fuse_sense``
reads 1 forever, across resets. ``power_on`` is a main-power cycle (functional reset); the always-on,
battery-backed domain that holds the tamper latch is reset only by the first ``power_on`` (battery
connection). ``load_keys`` plays the guarantee processor's restore contract: it writes the persisted floors
before locking (Gate 3 finding 2).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

GATE_BOOT, GATE_KEYLOAD, GATE_STALLED, GATE_AUTH, GATE_FUSED = range(5)


class SimLike(Protocol):
    """What the driver needs from a simulator (``CxxrtlSimulator`` or a port-renaming wrapper around one)."""

    def peek(self, name: str, index: int = 0) -> int: ...
    def poke(self, name: str, value: int) -> None: ...
    def step(self) -> None: ...
    def tick(self, cycles: int = 1) -> None: ...


@dataclass
class LeaseResult:
    accepted: bool
    reason: int
    cycles_waited: int


class GateDriver:
    """Drives the guarantee-processor side of a lease gate model."""

    def __init__(
        self,
        sim: SimLike,
        *,
        chip_id: bytes,
        profile: int,
        mode: int,
        fw_version: int = 1,
        has_telemetry_key: bool = False,
        fuse_latency: int = 1,
    ) -> None:
        self.sim = sim
        self.chip_id = chip_id
        self.profile = profile
        self.mode = mode
        self.fw_version = fw_version
        self.has_telemetry_key = has_telemetry_key
        self.fuse = False
        self.fuse_latency = fuse_latency
        self.burn_cycles = 0  # consecutive cycles of burn request so far
        self.battery_connected = False
        self.strobes: list[tuple[str, int]] = []
        self.enabled_cycles = 0

    # ---- low level -------------------------------------------------------------------------------------
    def tick(self, cycles: int = 1) -> None:
        for _ in range(cycles):
            self.sim.tick()
            self.burn_cycles = self.burn_cycles + 1 if self.sim.peek("tamper_fuse_burn") else 0
            if self.burn_cycles >= self.fuse_latency:
                self.fuse = True
            self.sim.poke("fuse_sense", int(self.fuse))
            self.sim.step()
            self._sample()

    def _sample(self) -> None:
        if self.sim.peek("compute_en"):
            self.enabled_cycles += 1
        if self.sim.peek("lease_accept"):
            self.strobes.append(("accept", 0))
        if self.sim.peek("lease_reject"):
            self.strobes.append(("reject", self.reason_now()))

    def reason_now(self) -> int:
        """The core's combinational reject reason is registered one cycle later; read the register."""
        return int(self.sim.peek("reject_reason"))

    def state(self) -> int:
        for name in ("gate_state", "state_o"):
            try:
                return int(self.sim.peek(name))
            except KeyError:
                continue
        raise KeyError("model exposes no gate state")

    # ---- bring-up --------------------------------------------------------------------------------------
    def power_on(self, *, wl_class: int = 0) -> None:
        sim = self.sim
        defaults = {
            "ls_valid": 0,
            "ls_byte": 0,
            "ls_last": 0,
            "tamper_trip": 0,
            "suspend_req": 0,
            "key_we": 0,
            "key_wdata": 0,
            "floor_we": 0,
            "floor_id": 0,
            "floor_ruleset": 0,
            "key_lock": 0,
        }
        for name, value in defaults.items():
            sim.poke(name, value)
        for name, value in (("key_sel", 0), ("wl_valid", 1), ("wl_class", wl_class), ("rcpt_req", 0)):
            try:
                sim.poke(name, value)
            except KeyError:
                continue
        sim.poke("chip_id_i", int.from_bytes(self.chip_id, "big"))
        sim.poke("profile_cfg", self.profile)
        sim.poke("mode_cfg", self.mode)
        sim.poke("fw_version_i", self.fw_version)
        sim.poke("fuse_sense", int(self.fuse))
        sim.poke("rst_n", 0)
        sim.poke("aon_rst_n", int(self.battery_connected))  # the battery-backed domain: reset once, ever
        sim.tick(2)
        sim.poke("aon_rst_n", 1)
        sim.poke("rst_n", 1)
        self.battery_connected = True
        sim.step()
        self.tick()  # BOOT -> KEYLOAD (or FUSED)

    def load_keys(
        self,
        k_gate: bytes,
        k_tel: bytes | None = None,
        *,
        floor: int | None = 0,
        ruleset_floor: int = 0,
        lock: bool = True,
    ) -> None:
        """Key bus: K_gate (and K_tel), then the persisted floors (``floor=None`` skips the restore, which the
        gate must answer by refusing to lock), then key_lock."""
        sim = self.sim
        writes = [(0, k_gate)] + ([(1, k_tel)] if k_tel is not None else [])
        for sel, key in writes:
            try:
                sim.poke("key_sel", sel)
            except KeyError:
                if sel:
                    continue
            sim.poke("key_we", 1)
            sim.poke("key_wdata", int.from_bytes(key, "big"))
            self.tick()
        sim.poke("key_we", 0)
        if floor is not None:
            sim.poke("floor_we", 1)
            sim.poke("floor_id", floor)
            sim.poke("floor_ruleset", ruleset_floor)
            self.tick()
            sim.poke("floor_we", 0)
        if lock:
            sim.poke("key_lock", 1)
            self.tick()
            sim.poke("key_lock", 0)

    # ---- lease stream ----------------------------------------------------------------------------------
    def send(self, message: bytes, *, max_wait: int = 2_000) -> LeaseResult:
        """Stream an ACG1 message and wait for the gate's verdict."""
        sim = self.sim
        self.strobes.clear()
        index = 0
        stall = 0
        while index < len(message):
            sim.poke("ls_valid", 1)
            sim.poke("ls_byte", message[index])
            sim.poke("ls_last", int(index == len(message) - 1))
            sim.step()
            ready = sim.peek("ls_ready") == 1
            self.tick()
            if ready:
                index += 1
                stall = 0
            else:
                stall += 1
                if stall > max_wait:
                    raise TimeoutError(f"ls_ready stuck low at byte {index}")
        sim.poke("ls_valid", 0)
        sim.poke("ls_last", 0)
        for waited in range(max_wait):
            if self.strobes:
                kind, _ = self.strobes[-1]
                if kind == "reject":
                    self.tick()  # let the reason register settle
                    return LeaseResult(False, self.reason_now(), waited)
                return LeaseResult(True, 0, waited)
            self.tick()
        raise TimeoutError("no lease verdict")

    def drain_to_stall(self, limit: int = 1_000_000) -> int:
        """Tick until compute_en is low; return how many enabled cycles were observed on the way."""
        start = self.enabled_cycles
        for _ in range(limit):
            if not self.sim.peek("compute_en"):
                return self.enabled_cycles - start
            self.tick()
        raise TimeoutError("lease never stalled")
