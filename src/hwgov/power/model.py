"""Switched-capacitance energy of a gate-level netlist from its switching activity (ARCHITECTURE.md §18).

For one window of ``cycles`` clock cycles (``specs/power_model.json``; every quantity an exact ``Fraction``,
fJ):

    E = sum over nets n        TC(n) * 1/2 * C(n) * Vdd^2               charging / discharging the net
      + sum over cells c       TC(out(c)) * E_internal(type(c))          internal / short-circuit energy
      + sum over flip-flops f  clocked_cycles(f) * (C_clk * Vdd^2 + E_clk)   clock pin and clock internals
      + sum over cells c       leakage(type(c)) * cycles / f_clk

    C(n) = wire_base + wire_per_fanout * fanout(n) + sum of the input-pin capacitances n drives
           (+ primary_output_load for a primary output)

``TC`` is the SAIF toggle count. A flip-flop behind the clock gate is clocked only in the cycles in which the
gate's enable is 1 (the enable net's SAIF ``T1``, one time unit per cycle); every other flip-flop every cycle.
The clock net itself is not in the switching sum (it is sampled once per cycle, so its VCD shows no toggles);
the clock term above is its energy. ``nameplate_energy`` is the a-priori estimate used as calibration
iteration 0: no activity data, a fixed activity factor on every net and every flip-flop always clocked.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path

from hwgov.power.saif import BitActivity
from hwgov.sim.toolchain import repo_root

FF_PREFIX = "$_DFF"
SPEC_PATH = Path("specs") / "power_model.json"


@dataclass(frozen=True)
class CellSpec:
    pins: Mapping[str, Fraction]
    output: str
    internal_per_toggle: Fraction
    leakage: Fraction  # nW
    clock_pin: Fraction = Fraction(0)
    clock_internal_per_cycle: Fraction = Fraction(0)


@dataclass(frozen=True)
class PowerSpec:
    vdd: Fraction
    clock_hz: Fraction
    wire_base: Fraction
    wire_per_fanout: Fraction
    primary_output_load: Fraction
    cells: Mapping[str, CellSpec]
    flip_flop: CellSpec
    enable_net: str
    gated_registers: tuple[str, ...]
    nameplate_activity: Fraction

    def cell(self, cell_type: str) -> CellSpec:
        if cell_type.startswith(FF_PREFIX):
            return self.flip_flop
        spec = self.cells.get(cell_type)
        if spec is None:
            raise ValueError(f"no power model for cell type {cell_type}")
        return spec


def _cell(raw: Mapping[str, object]) -> CellSpec:
    pins = raw["pins"]
    assert isinstance(pins, dict)
    return CellSpec(
        {k: Fraction(str(v)) for k, v in pins.items()},
        str(raw["output"]),
        Fraction(str(raw["internal_per_toggle"])),
        Fraction(str(raw["leakage"])),
        Fraction(str(raw.get("clock_pin", "0"))),
        Fraction(str(raw.get("clock_internal_per_cycle", "0"))),
    )


def load_spec(path: Path | None = None) -> PowerSpec:
    raw = json.loads((path or repo_root() / SPEC_PATH).read_text(encoding="utf-8"))
    if raw.get("schema") != "hwgov-power-model" or raw.get("version") != 1:
        raise ValueError("not a version-1 power model")
    cells = {name: _cell(c) for name, c in raw["cells"].items() if name != "flip_flop"}
    return PowerSpec(
        Fraction(raw["vdd"]),
        Fraction(raw["clock_hz"]),
        Fraction(raw["wire"]["base"]),
        Fraction(raw["wire"]["per_fanout"]),
        Fraction(raw["primary_output_load"]),
        cells,
        _cell(raw["cells"]["flip_flop"]),
        str(raw["clock_gating"]["enable_net"]),
        tuple(raw["clock_gating"]["gated_registers"]),
        Fraction(raw["nameplate"]["activity_factor"]),
    )


@dataclass(frozen=True)
class NetlistPower:
    """The per-netlist part of the model: what one toggle of each bit costs, and the per-cycle terms."""

    toggle_energy: Mapping[int, Fraction]  # bit -> fJ per toggle (switching + internal of its driver)
    leakage_per_cycle: Fraction  # fJ
    clock_energy_per_ff_cycle: Fraction  # fJ
    gated_ffs: int
    free_ffs: int
    enable_bit: int
    clock_bits: frozenset[int]
    cells: int


def _module(netlist: Mapping[str, object], top: str) -> Mapping[str, Mapping[str, object]]:
    modules = netlist["modules"]
    assert isinstance(modules, dict)
    module = modules[top]
    assert isinstance(module, dict)
    return module


def netlist_power(  # noqa: PLR0912, PLR0915 - one pass over cells, ports and nets, case by case
    netlist: Mapping[str, object], top: str, spec: PowerSpec
) -> NetlistPower:
    module = _module(netlist, top)
    cells = module["cells"]
    ports = module["ports"]
    names = module["netnames"]
    assert isinstance(cells, dict)
    assert isinstance(ports, dict)
    assert isinstance(names, dict)

    pin_cap: dict[int, Fraction] = {}
    fanout: dict[int, int] = {}
    internal: dict[int, Fraction] = {}
    clock_bits: set[int] = set()
    leakage = Fraction(0)
    gated = free = 0
    gated_q: set[int] = set()
    for name in spec.gated_registers:
        net = names.get(name)
        if net is None:
            raise ValueError(f"gated register {name} not in the netlist")
        gated_q.update(b for b in net["bits"] if isinstance(b, int))
    for cell in cells.values():
        ctype = str(cell["type"])
        cs = spec.cell(ctype)
        leakage += cs.leakage
        conns = cell["connections"]
        dirs = cell["port_directions"]
        for port, bits in conns.items():
            for bit in bits:
                if not isinstance(bit, int):
                    continue
                if dirs[port] == "output":
                    internal[bit] = internal.get(bit, Fraction(0)) + cs.internal_per_toggle
                elif ctype.startswith(FF_PREFIX) and port == "C":
                    clock_bits.add(bit)
                else:
                    pin_cap[bit] = pin_cap.get(bit, Fraction(0)) + cs.pins[port]
                    fanout[bit] = fanout.get(bit, 0) + 1
        if ctype.startswith(FF_PREFIX):
            q = [b for b in conns["Q"] if isinstance(b, int)]
            if q and q[0] in gated_q:
                gated += 1
            else:
                free += 1
    for port in ports.values():
        if port["direction"] == "output":
            for bit in port["bits"]:
                if isinstance(bit, int):
                    pin_cap[bit] = pin_cap.get(bit, Fraction(0)) + spec.primary_output_load
                    fanout[bit] = fanout.get(bit, 0) + 1
    all_bits = {b for net in names.values() for b in net["bits"] if isinstance(b, int)}
    half_v2 = spec.vdd * spec.vdd / 2
    toggle_energy: dict[int, Fraction] = {}
    for bit in all_bits - clock_bits:
        cap = spec.wire_base + spec.wire_per_fanout * fanout.get(bit, 0) + pin_cap.get(bit, Fraction(0))
        toggle_energy[bit] = half_v2 * cap + internal.get(bit, Fraction(0))
    enable = names.get(spec.enable_net)
    if enable is None or len(enable["bits"]) != 1 or not isinstance(enable["bits"][0], int):
        raise ValueError(f"clock-gate enable {spec.enable_net} is not a 1-bit net of {top}")
    ff = spec.flip_flop
    clock_energy = ff.clock_pin * spec.vdd * spec.vdd + ff.clock_internal_per_cycle
    # leakage nW * (1 / f) s = 1e-9 W * s / f = 1e6 fJ / f
    leakage_per_cycle = leakage * Fraction(10**6) / spec.clock_hz
    return NetlistPower(
        toggle_energy,
        leakage_per_cycle,
        clock_energy,
        gated,
        free,
        int(enable["bits"][0]),
        frozenset(clock_bits),
        len(cells),
    )


@dataclass(frozen=True)
class EnergyBreakdown:
    """Energy of one window (fJ, exact)."""

    cycles: int
    switching: Fraction  # nets + driver internals
    clock: Fraction
    leakage: Fraction

    @property
    def total(self) -> Fraction:
        return self.switching + self.clock + self.leakage

    def power_watts(self, spec: PowerSpec) -> Fraction:
        return self.total * Fraction(1, 10**15) * spec.clock_hz / self.cycles


def window_energy(model: NetlistPower, bits: Mapping[int, BitActivity], cycles: int) -> EnergyBreakdown:
    """Energy of a window from per-bit SAIF activity (``hwgov.power.saif.bits_by_net``)."""
    missing = [b for b in model.toggle_energy if b not in bits]
    if missing:
        raise ValueError(f"{len(missing)} netlist bits have no activity (e.g. bit {missing[0]})")
    enable = bits[model.enable_bit]
    if enable.t0 + enable.t1 != cycles:
        raise ValueError("the activity does not span the window")
    switching = sum((model.toggle_energy[b] * bits[b].tc for b in model.toggle_energy), Fraction(0))
    clock = model.clock_energy_per_ff_cycle * (model.free_ffs * cycles + model.gated_ffs * enable.t1)
    return EnergyBreakdown(cycles, switching, clock, model.leakage_per_cycle * cycles)


def nameplate_energy(model: NetlistPower, spec: PowerSpec, cycles: int) -> Fraction:
    """Iteration 0 of the calibration: an a-priori per-cycle energy with no activity data."""
    per_cycle = (
        model.leakage_per_cycle
        + model.clock_energy_per_ff_cycle * (model.free_ffs + model.gated_ffs)
        + spec.nameplate_activity * sum(model.toggle_energy.values(), Fraction(0))
    )
    return per_cycle * cycles
