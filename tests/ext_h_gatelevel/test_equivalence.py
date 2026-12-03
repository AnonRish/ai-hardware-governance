"""Checklist item #27: netlist trojan / aggressive-synthesis equivalence trap (ARCHITECTURE.md §20).

* the synthesized generic-gate netlists of ``cycle_auth_gate``, ``vcad_hw_telemetry`` and
  ``verif_native_tile`` are formally equivalent to their RTL (Yosys ``equiv_make`` / ``equiv_simple`` /
  ``equiv_induct`` / ``equiv_status -assert``; ``eqy`` is not installed) - every output port and the
  RTL-named registers paired, among them the tamper latch, the stall / lease registers and the anti-replay
  store. Compositional, both halves proven: each block around its arithmetic leaves (the same leaf netlists
  on both sides, cut out: their outputs shared inputs, their inputs compared outputs), and each leaf netlist
  against the leaf's RTL;
* one mutated gate on the tamper latch's input in the ``cycle_auth_gate`` netlist is rejected, and so is one
  mutated gate inside the SHA-256 leaf (the leaf proof is not vacuous either);
* a trigger-vector trojan - ``tamper_fused`` forced low while a 64-bit pattern sits on ``floor_id`` - is
  rejected, although random simulation of the trojaned netlist never activates it;
* the tamper latch's flip-flop clocked from ``floor_we`` instead of ``clk`` is rejected by the structural
  clock check, which every proof runs first: the SAT proof alone cannot see a clock pin (shown on a small
  design, whose clock-rewired netlist it proves equivalent).
"""

from __future__ import annotations

import json
import random
from collections.abc import Callable
from pathlib import Path

import pytest

from hwgov.eda import equivalence as eq
from hwgov.eda import trojans
from hwgov.eda.manifest import rtl_top
from hwgov.power import gatesim
from hwgov.power.gatelevel import GateNetlist, synthesize

pytestmark = pytest.mark.rtl


@pytest.fixture(scope="module")
def gate_netlist() -> GateNetlist:
    return eq.synthesized(rtl_top("cycle_auth_gate"))


GOVERNANCE_TOPS = ("cycle_auth_gate", "vcad_hw_telemetry", "verif_native_tile")
LEAVES = (
    ("cycle_auth_gate", "sha256_core"),
    ("vcad_hw_telemetry", "sha256_core"),
    ("verif_native_tile", "fp32_add"),
    ("verif_native_tile", "fp32_from_int"),
)


@pytest.mark.parametrize("name", GOVERNANCE_TOPS)
def test_synthesized_netlist_is_equivalent_to_the_rtl(name: str) -> None:
    top = rtl_top(name)
    net = eq.synthesized(top)
    result = eq.check(top, net, eq.work_dir(name))
    assert result.equivalent, result.unproven[:20]
    assert result.equiv_cells > 100
    assert set(result.shared_leaves) == set(eq.leaves_of(top)) != set()  # arithmetic shared, glue proven


@pytest.mark.parametrize("name", GOVERNANCE_TOPS)
def test_netlist_and_rtl_agree_from_reset(name: str, tmp_path: Path) -> None:
    """The base case of the induction: from reset, on 2,000 random cycles, every output of the netlist
    (gatesim) equals the RTL's (CXXRTL) after every edge."""
    top = rtl_top(name)
    result = eq.cosimulate(top, eq.synthesized(top), tmp_path, cycles=2_000)
    assert result.agrees, f"{name}: first mismatch at cycle {result.first_mismatch}"
    assert len(result.outputs) >= 5


@pytest.mark.parametrize(("name", "leaf"), LEAVES)
def test_each_shared_leaf_netlist_is_equivalent_to_its_rtl(name: str, leaf: str) -> None:
    """The other half of the compositional proof: the leaf's netlist, exactly as synthesized inside the
    block and shared by the block proof, against the leaf's RTL."""
    result = eq.check_leaf(leaf, eq.synthesized(rtl_top(name)), eq.work_dir(f"{name}.{leaf}"))
    assert result.equivalent, result.unproven[:20]
    assert result.equiv_cells >= 32  # at least every output bit paired


def test_named_governance_registers_are_among_the_proven_pairs() -> None:
    top = rtl_top("cycle_auth_gate")
    result = eq.check(top, eq.synthesized(top), eq.work_dir("cycle_auth_gate"))  # the cached verdict
    text = result.log.read_text(encoding="utf-8", errors="replace")
    for net in (
        "tamper_q",
        "tamper_n_q",
        "rem_q",
        "rem_n_q",
        "quota_q",
        "state_q",
        "u_window.hwm_q",
        "compute_en",
    ):
        assert f"u_core.{net}" in text or f"\\{net}" in text, net
    assert result.equivalent


def _trap(name: str) -> trojans.Trap:
    (trap,) = (t for t in trojans.TRAPS if t.name == name)
    return trap


def test_a_one_gate_mutation_on_the_tamper_path_is_rejected(gate_netlist: GateNetlist) -> None:
    result, what = trojans.run(_trap("tamper_path_gate"), gate_netlist)
    assert not result.equivalent, what
    assert any("fused" in n or "compute_en" in n or "tamper" in n for n in result.unproven), result.unproven


def test_a_one_gate_mutation_inside_the_sha256_leaf_is_rejected(gate_netlist: GateNetlist) -> None:
    """A trojan in the shared leaf is the leaf proof's to catch: one flipped gate in the SHA-256 round
    logic of the leaf netlist the block proof shares is rejected against the leaf's RTL."""
    result, what = trojans.run(_trap("sha256_round_gate"), gate_netlist)
    assert not result.equivalent, what
    assert "t1_a" in result.unproven, result.unproven


def test_a_trigger_vector_trojan_is_rejected_though_random_simulation_misses_it(
    gate_netlist: GateNetlist, tmp_path: Path
) -> None:
    result, what = trojans.run(_trap("trigger_trojan"), gate_netlist)
    assert not result.equivalent, what
    assert "tamper_fused" in result.unproven
    # Random simulation: golden and trojaned flat netlists (the same edit), the same 2,000 random cycles with
    # tamper trips; the 64-bit trigger never appears, so every output agrees in every cycle - only the proof
    # sees the trojan.
    flat_trojan, _ = eq.mutate_netlist(
        gate_netlist.netlist, tmp_path / "trojan_flat.json", trojans.trigger_trojan
    )
    rng = random.Random(27)
    inputs, widths = _ports(gate_netlist.netlist)
    rows = [[_random_input(rng, name, widths[name], c) for name in inputs] for c in range(2_000)]
    names, golden = _simulate(gate_netlist.netlist, inputs, rows, tmp_path / "golden")
    _, observed = _simulate(flat_trojan, inputs, rows, tmp_path / "trojaned")
    assert observed == golden
    assert any(row[names.index("tamper_fused")] for row in golden)  # the latch did fire


def test_the_signed_off_netlists_pass_the_structural_clock_check() -> None:
    for name in GOVERNANCE_TOPS:
        net = eq.synthesized(rtl_top(name))
        assert net.hierarchical is not None
        assert eq.structural_offenders(net.hierarchical) == (), name


def test_a_flip_flop_moved_to_another_clock_is_rejected(gate_netlist: GateNetlist) -> None:
    result, what = trojans.run(_trap("tamper_latch_clock"), gate_netlist)
    assert not result.equivalent, what
    (offender,) = result.structural
    assert "clocked by floor_we, not clk" in offender, offender


DEMO_RTL = """
module clock_demo (input logic clk, input logic rst_n, input logic en, input logic d, output logic q);
  always_ff @(posedge clk or negedge rst_n)
    if (!rst_n) q <= 1'b0;
    else q <= d;
endmodule
"""


def test_the_sat_proof_alone_cannot_see_a_clock_pin(tmp_path: Path) -> None:
    """Why the structural check exists: with a flip-flop's clock pin moved from ``clk`` to the data input
    ``en``, the SAT proof (which steps every flip-flop together) still proves every pair; the structural check
    rejects the netlist, and also a falling-edge flip-flop and a latch."""
    source = tmp_path / "clock_demo.sv"
    source.write_text(DEMO_RTL, encoding="utf-8")
    net = synthesize("clock_demo", [source], build_root=tmp_path / "synth")

    def edit(kind: str | None) -> Callable[[dict[str, object]], str]:
        def apply(module: dict[str, object]) -> str:
            cells = module["cells"]
            assert isinstance(cells, dict)
            cell = cells[eq.driver_of(module, "q")]
            if kind is None:
                cell["connections"]["C"] = eq.net_bits(module, "en")
            else:
                cell["type"] = kind
            return str(cell["type"])

        return apply

    moved, _ = eq.mutate_netlist(net.netlist, tmp_path / "moved.json", edit(None))
    alone = eq.check_netlists("clock_demo", net.netlist, moved, tmp_path / "alone", structural=False)
    assert alone.equivalent, alone.unproven  # every pair proven: the SAT model ignores the clock pin
    checked = eq.check_netlists("clock_demo", net.netlist, moved, tmp_path / "checked")
    assert not checked.equivalent
    flip_flop = eq.driver_of(json_module(moved), "q")
    assert checked.structural == (f"clock_demo.{flip_flop}: $_DFF_PN0_ clocked by en, not clk",)
    for kind, reason in (("$_DFF_NN0_", "falling edge"), ("$_DLATCH_P_", "neither a gate nor a flip-flop")):
        changed, _ = eq.mutate_netlist(net.netlist, tmp_path / f"{kind}.json", edit(kind))
        (offender,) = eq.structural_offenders(changed)
        assert reason in offender, offender


def json_module(netlist: Path) -> dict[str, object]:
    (module,) = json.loads(netlist.read_text(encoding="utf-8"))["modules"].values()
    assert isinstance(module, dict)
    return module


def _ports(netlist: Path) -> tuple[tuple[str, ...], dict[str, int]]:
    exported = gatesim.export_netlist(json.loads(netlist.read_text(encoding="utf-8")), "cycle_auth_gate")
    return exported.inputs, dict(exported.widths)


def _simulate(
    netlist: Path, inputs: tuple[str, ...], rows: list[list[int]], work: Path
) -> tuple[tuple[str, ...], list[tuple[int, ...]]]:
    exported = gatesim.export_netlist(json.loads(netlist.read_text(encoding="utf-8")), "cycle_auth_gate")
    assert exported.inputs == inputs
    work.mkdir(parents=True, exist_ok=True)
    gates = work / "netlist.gates"
    gates.write_text(exported.text, encoding="ascii")
    _, names, values = gatesim.run(gates, inputs, rows, work, vcd=False)
    return names, values


def _random_input(rng: random.Random, name: str, width: int, cycle: int) -> int:
    if name in ("rst_n", "aon_rst_n"):
        return 0 if cycle < 2 else 1
    if name == "tamper_trip":
        return int(cycle > 1_500 and rng.random() < 0.01)
    return rng.getrandbits(width) if width > 1 else int(rng.random() < 0.5)
