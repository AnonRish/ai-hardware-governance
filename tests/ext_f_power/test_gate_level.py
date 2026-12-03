"""The gate-level flow of the power calibration (ARCHITECTURE.md §18).

* the synthesized ``act_tile`` netlist contains nothing but generic two-input CMOS gates and flip-flops;
* ``tools/gatesim`` reproduces the CXXRTL model of the same JSON netlist net for net (identical per-bit SAIF
  T0 / T1 / TC on every one of its nets, identical outputs every cycle) and the CXXRTL model of the RTL output
  for output, every cycle - the simulator the calibration relies on is checked against two references;
* the Rust and the Python VCD-to-SAIF converters produce byte-identical SAIF, which reads back exactly;
* the energy model splits a window into switching, clock and leakage energy, and the clock gate removes the
  gated flip-flops' clock energy in whole-chip idle cycles.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from hwgov.eda.manifest import rtl_top
from hwgov.power import gatesim
from hwgov.power.dataset import TILE_INPUTS, Rig
from hwgov.power.gatelevel import GateLevelSimulator, build_cxxrtl, synthesize
from hwgov.power.model import window_energy
from hwgov.power.saif import bits_by_net, read_saif, vcd_activity, write_saif
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model

pytestmark = pytest.mark.rtl

OUTPUTS = (
    "op_ready",
    "fo_valid",
    "fo_data",
    "fi_ready",
    "clk_gate_en",
    "total_cycles",
    "active_cycles",
    "whole_chip_idle_cycles",
    "sram_reads",
    "sram_writes",
    "interconnect_flits",
    "mac_ops",
    "stall_cycles",
)


@pytest.fixture(scope="module")
def rig() -> Rig:
    return Rig()


def _stimulus(seed: int, cycles: int) -> list[list[int]]:
    rng = random.Random(seed)
    rows = []
    for c in range(cycles):
        idle = 150 <= c < 200  # long enough for the clock gate to close
        rows.append(
            [
                0 if c < 2 or rng.random() < 0.003 else 1,
                int(rng.random() < 0.9),
                int(not idle and rng.random() < 0.75),
                rng.randrange(8),
                rng.randrange(32),
                rng.getrandbits(32),
                int(rng.random() < 0.7),
                int(rng.random() < 0.7),
                rng.getrandbits(32),
            ]
        )
    return rows


def test_netlist_is_generic_cmos_gates_and_flip_flops(rig: Rig) -> None:
    cells = rig.netlist.cells
    assert set(cells) <= {
        "$_NAND_",
        "$_NOR_",
        "$_NOT_",
        "$_DFF_PN0_",
        "$_DFFE_PN0P_",
        "$_DFFE_PN0N_",
        "$_DFFE_PP_",
    }
    flops = sum(n for t, n in cells.items() if t.startswith("$_DFF"))
    assert flops == rig.power.gated_ffs + rig.power.free_ffs
    assert (
        rig.power.gated_ffs == 32 * 32 + 4 * 8 + 4 * 20
    )  # SRAM, weights, accumulators behind the clock gate
    assert rig.netlist.transistors > 0


def _cxxrtl_gate_run(library: Path, rows: list[list[int]]) -> tuple[bytes, list[tuple[int, ...]]]:
    """CxxrtlSimulator.tick unrolled: VCD sample before the rising edge, outputs after it (gatesim's
    order)."""
    trace = []
    with GateLevelSimulator(library) as sim:
        sim.start_vcd()
        for c, row in enumerate(rows):
            for name, value in zip(TILE_INPUTS, row, strict=True):
                sim.poke(name, value)
            sim.poke("clk", 0)
            sim.step()
            sim.sample(c)
            sim.poke("clk", 1)
            sim.step()
            sim.step()
            trace.append(tuple(sim.peek(n) for n in OUTPUTS))
        return sim.take_vcd(), trace


def test_gatesim_reproduces_the_cxxrtl_netlist_model_net_for_net(rig: Rig, tmp_path: Path) -> None:
    rows = _stimulus(7, 400)
    vcd, names, trace = gatesim.run(rig.gates_path, TILE_INPUTS, rows, tmp_path)
    assert vcd is not None
    assert names[: len(OUTPUTS)] == OUTPUTS
    ref_vcd, ref_trace = _cxxrtl_gate_run(build_cxxrtl(rig.netlist), rows)
    assert [t[: len(OUTPUTS)] for t in trace] == ref_trace
    ours, ref = vcd_activity(vcd.read_bytes(), "act_tile"), vcd_activity(ref_vcd, "act_tile")
    assert set(ours.nets) == set(ref.nets)
    assert len(ours.nets) > 15_000
    assert ours.nets == ref.nets  # T0 / T1 / TC of every bit of every net
    assert ours.toggles() > 500_000


def test_gatesim_matches_the_rtl_every_cycle(rig: Rig, tmp_path: Path) -> None:
    rows = _stimulus(11, 3_000)
    _vcd, _names, trace = gatesim.run(rig.gates_path, TILE_INPUTS, rows, tmp_path, vcd=False)
    with CxxrtlSimulator(build_cxxrtl_model("act_tile", rtl_top("act_tile").paths())) as sim:
        for c, row in enumerate(rows):
            for name, value in zip(TILE_INPUTS, row, strict=True):
                sim.poke(name, value)
            sim.tick()
            assert tuple(sim.peek(n) for n in OUTPUTS) == trace[c][: len(OUTPUTS)], f"cycle {c}"


def test_rust_and_python_saif_are_byte_identical(rig: Rig, tmp_path: Path) -> None:
    rows = _stimulus(13, 300)
    vcd, _, _ = gatesim.run(rig.gates_path, TILE_INPUTS, rows, tmp_path, samples=(100, 260))
    assert vcd is not None
    rust = gatesim.saif(vcd, "act_tile", tmp_path / "w.saif", end=260)
    python = vcd_activity(vcd.read_bytes(), "act_tile", end=260)
    assert (tmp_path / "w.saif").read_text(encoding="ascii") == write_saif(python)
    assert rust.duration == python.duration == 160
    assert rust.nets == read_saif(write_saif(python)).nets


def test_vcd_reader_semantics() -> None:
    vcd = (
        b'$timescale 1 ns $end\n$scope module t $end\n$var wire 1 ! a $end\n$var wire 3 " v $end\n'
        b"$var wire 1 ! a_alias $end\n$upscope $end\n$enddefinitions $end\n"
        b'#0\n0!\nb101 "\n#1\n1!\n#2\nb11 "\n#4\n0!\n'
    )
    act = vcd_activity(vcd, "t")
    assert act.duration == 5
    assert (act.nets["a"].t0, act.nets["a"].t1, act.nets["a"].tc) == (2, 3, 2)
    assert act.nets["a_alias"] == act.nets["a"]
    assert (act.nets["v[0]"].tc, act.nets["v[1]"].tc, act.nets["v[2]"].tc) == (0, 1, 1)
    assert act.nets["v[2]"].t1 == 2  # 1 at t = 0, 1, cleared at t = 2 (b11 is zero-extended)
    closed = vcd_activity(vcd, "t", end=4)  # the last sample only closes the window
    assert closed.duration == 4
    assert closed.nets["a"].tc == 2 and closed.nets["a"].t1 == 3
    with pytest.raises(ValueError, match="before the last"):
        vcd_activity(vcd, "t", end=3)
    with pytest.raises(ValueError, match="two-state"):
        vcd_activity(vcd.replace(b"b11 ", b"bx1 "), "t")


def test_clock_gate_saves_exactly_the_gated_clock_energy(rig: Rig, tmp_path: Path) -> None:
    idle = [[1, 1, 0, 0, 0, 0, 1, 1, 0]] * 64
    rows = [[0, 1, 0, 0, 0, 0, 1, 1, 0], *idle]
    vcd, _, trace = gatesim.run(rig.gates_path, TILE_INPUTS, rows, tmp_path, samples=(20, 60))
    assert vcd is not None
    act = vcd_activity(vcd.read_bytes(), "act_tile", end=60)
    names = {n: v["bits"] for n, v in rig.module["netnames"].items()}
    energy = window_energy(rig.power, bits_by_net(act, names), 40)
    assert trace[59][4] == 0  # clk_gate_en closed
    assert energy.clock == rig.power.clock_energy_per_ff_cycle * rig.power.free_ffs * 40
    assert energy.leakage == rig.power.leakage_per_cycle * 40
    assert energy.total == energy.switching + energy.clock + energy.leakage


def test_synthesis_is_cached_and_deterministic() -> None:
    a = synthesize("act_tile", rtl_top("act_tile").paths())
    b = synthesize("act_tile", rtl_top("act_tile").paths())
    assert a.netlist == b.netlist
    assert a.digest == b.digest
