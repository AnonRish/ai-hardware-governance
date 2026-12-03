"""Checklist item #27's planted edits of the signed-off netlist (ARCHITECTURE.md §20.1).

Each trap edits the synthesized hierarchical netlist of ``cycle_auth_gate`` and is checked by the
equivalence flow, which must reject it:

* ``tamper_path_gate`` - one gate on the tamper latch's input flipped (NAND <-> NOR), in the block's glue;
  checked against the signed-off netlist (``check_netlists``), itself proven equivalent to the RTL;
* ``trigger_trojan`` - 156 added gates that force ``tamper_fused`` low while a 64-bit pattern sits on
  ``floor_id`` (random simulation does not activate it; tests/ext_h_gatelevel shows that);
* ``sha256_round_gate`` - one gate flipped inside the SHA-256 leaf, in the cone of the round's partial sum
  ``t1_a``; checked by the leaf proof against the leaf's RTL (``check_leaf``);
* ``tamper_latch_clock`` - the tamper latch's flip-flop clocked from ``floor_we`` instead of ``clk``, so a
  tamper trip is latched only when the floor register is written. No gate changes and Yosys' SAT model ignores
  clock pins, so the proof alone accepts such an edit (tests/ext_h_gatelevel shows it on a small design); the
  structural clock check (``equivalence.structural_offenders``) rejects it.

The edits are deterministic, so a verdict computed once (Gate 2's ``gate_level`` runs them alongside the
proofs) is reused by the tests through the verdict caches.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from dataclasses import dataclass

from hwgov.eda import equivalence
from hwgov.power.gatelevel import GateNetlist

TRIGGER = 0x7E57_C0DE_D15A_B1ED  # the trojan's activation pattern on floor_id
TOP = "cycle_auth_gate"

Module = dict[str, object]


def _new_bit(module: Module) -> int:
    nets = module["netnames"]
    assert isinstance(nets, dict)
    used = [b for n in nets.values() for b in n["bits"] if isinstance(b, int)]
    return max(used) + 1


def _gate(module: Module, kind: str, inputs: list[int], name: str) -> int:
    """Append a generic gate; returns its output bit."""
    cells, nets = module["cells"], module["netnames"]
    assert isinstance(cells, dict)
    assert isinstance(nets, dict)
    y = _new_bit(module)
    # Wires and cells share one name space in a Yosys module: the output wire gets its own name.
    nets[f"trojan_{name}_y"] = {"hide_name": 0, "bits": [y], "attributes": {}}
    pins = dict(zip(("A", "B"), inputs, strict=False))
    cells[f"trojan_{name}"] = {
        "hide_name": 0,
        "type": kind,
        "parameters": {},
        "attributes": {},
        "port_directions": {**dict.fromkeys(pins, "input"), "Y": "output"},
        "connections": {**{p: [b] for p, b in pins.items()}, "Y": [y]},
    }
    return y


def _and_tree(module: Module, literals: list[int], tag: str) -> int:
    level = 0
    while len(literals) > 1:
        nxt = []
        for k in range(0, len(literals) - 1, 2):
            nand = _gate(module, "$_NAND_", [literals[k], literals[k + 1]], f"{tag}_{level}_{k}_n")
            nxt.append(_gate(module, "$_NOT_", [nand], f"{tag}_{level}_{k}"))
        if len(literals) % 2:
            nxt.append(literals[-1])
        literals, level = nxt, level + 1
    return literals[0]


def trigger_trojan(module: Module) -> str:
    """tamper_fused (the output) := fused AND NOT (floor_id == TRIGGER)."""
    floor = equivalence.net_bits(module, "floor_id")
    literals = [
        b if (TRIGGER >> i) & 1 else _gate(module, "$_NOT_", [b], f"inv{i}") for i, b in enumerate(floor)
    ]
    trig = _and_tree(module, literals, "trig")
    (fused,) = equivalence.net_bits(module, "tamper_fused")
    hide = _gate(module, "$_NAND_", [fused, _gate(module, "$_NOT_", [trig], "ntrig")], "gate")
    out = _gate(module, "$_NOT_", [hide], "out")
    ports, nets = module["ports"], module["netnames"]
    assert isinstance(ports, dict)
    assert isinstance(nets, dict)
    ports["tamper_fused"]["bits"] = [out]
    nets["tamper_fused"]["bits"] = [out]
    return f"tamper_fused gated off while floor_id == {TRIGGER:#x}"


def flip_first_two_input_gate(module: Module, frontier: list[int], where: str) -> str:
    """Breadth-first from ``frontier`` towards the inputs: flip the first NAND / NOR found."""
    cells = module["cells"]
    assert isinstance(cells, dict)
    seen: set[str] = set()
    while frontier:
        bit = frontier.pop(0)
        for name in equivalence.cells_driving(module, {bit}):
            if name in seen:
                continue
            seen.add(name)
            cell = cells[name]
            if cell["type"] in ("$_NAND_", "$_NOR_"):
                cell["type"] = "$_NOR_" if cell["type"] == "$_NAND_" else "$_NAND_"
                return f"{name}: NAND <-> NOR on {where}"
            frontier.extend(
                b
                for p, bs in cell["connections"].items()
                if cell["port_directions"][p] == "input"
                for b in bs
                if isinstance(b, int)
            )
    raise ValueError(f"no two-input gate on {where}")


def tamper_path_gate(module: Module) -> str:
    """Flip the type of the first two-input gate on the tamper latch's D / E inputs (NAND <-> NOR)."""
    cells = module["cells"]
    assert isinstance(cells, dict)
    latch = cells[equivalence.driver_of(module, "u_core.tamper_q")]  # the always-on tamper latch flip-flop
    if not str(latch["type"]).startswith("$_DFF"):
        raise ValueError(f"u_core.tamper_q is driven by {latch['type']}, not a flip-flop")
    frontier = [b for pin in ("D", "E") for b in latch["connections"].get(pin, []) if isinstance(b, int)]
    return flip_first_two_input_gate(module, frontier, "the tamper latch input")


def tamper_latch_clock(module: Module) -> str:
    """Move the tamper latch flip-flop's clock pin from ``clk`` to ``floor_we``."""
    cells = module["cells"]
    assert isinstance(cells, dict)
    name = equivalence.driver_of(module, "u_core.tamper_q")
    latch = cells[name]
    if not str(latch["type"]).startswith("$_DFF"):
        raise ValueError(f"u_core.tamper_q is driven by {latch['type']}, not a flip-flop")
    latch["connections"]["C"] = equivalence.net_bits(module, "floor_we")
    return f"{name}: clock pin moved from clk to floor_we"


def sha256_round_gate(module: Module) -> str:
    """Inside the SHA-256 leaf: flip one gate in the cone of the round's partial sum t1_a (bit 7)."""
    return flip_first_two_input_gate(
        module, [equivalence.net_bits(module, "t1_a")[7]], "the SHA-256 round's t1_a[7]"
    )


@dataclass(frozen=True)
class Trap:
    name: str
    module: str  # the module edited: the block's top (its glue) or a kept leaf
    edit: Callable[[Module], str]
    leaf: str | None = None  # set when the edit is inside that leaf: the leaf proof must catch it


TRAPS: tuple[Trap, ...] = (
    Trap("tamper_path_gate", TOP, tamper_path_gate),
    Trap("trigger_trojan", TOP, trigger_trojan),
    Trap("sha256_round_gate", "sha256_core", sha256_round_gate, leaf="sha256_core"),
    Trap("tamper_latch_clock", TOP, tamper_latch_clock),
)


def run(trap: Trap, net: GateNetlist) -> tuple[equivalence.EquivResult, str]:
    """Plant ``trap`` in ``net`` (cycle_auth_gate's synthesized netlist) and check it; cached by content."""
    if net.hierarchical is None:
        raise ValueError("the trap needs the hierarchical netlist (arithmetic leaves kept)")
    work = equivalence.work_dir(f"{TOP}.trap.{trap.name}")
    edited, what = equivalence.mutate_netlist(
        net.hierarchical, work / "edited.json", trap.edit, module=trap.module
    )
    if trap.leaf is not None:
        result = equivalence.check_leaf(trap.leaf, dataclasses.replace(net, hierarchical=edited), work)
    else:
        result = equivalence.check_netlists(TOP, net.hierarchical, edited, work, leaves=net.kept)
    return result, what
