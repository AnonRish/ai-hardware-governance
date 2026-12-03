"""Area, cell-count and critical-path overhead of the governance logic (Extension H, ARCHITECTURE.md §20).

Every figure comes from the generic two-input CMOS netlists of ``hwgov.power.gatelevel.synthesize`` (no PDK is
installed, ``[UNAVAILABLE_IN_ENV]``): cell counts by type, Yosys' transistor estimate (``stat -tech cmos``),
flip-flops, and the logic depth - the longest combinational path, in gate levels, from a primary input or a
flip-flop output to a primary output or a flip-flop input. The depth is the critical path in unit gate delays;
absolute area (um^2) and delay (ps) need a standard-cell library and sign-off timing
(``[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]``).

Every governance block of the repository - the lease gate (``cycle_auth_gate``), its VCAD meters and receipts
(``vcad_hw_telemetry``), Guaranteeable Memory (``guaranteeable_mem_ctrl``), the confidential network logger
(``conf_net_logger``) and the tile's ACT1 receipt unit (``act_telemetry``) - is compared with the baseline
compute tiles (``act_tile``, the verification-native ``verif_native_tile``); the ratio says how much logic the
governance adds relative to these small reference tiles, not to a production accelerator die.

Three caveats the report repeats: ``verif_native_tile`` contains one ``guaranteeable_mem_ctrl`` (its local
memory), so that baseline already includes governance logic; every netlist comes from the recipe the
equivalence proofs use (arithmetic leaves synthesized as kept modules, then flattened), which an area-driven
flow without those constraints may shrink; and only the ``EQUIVALENCE_PROVEN`` blocks are the very netlists
those proofs sign off - the others are synthesized the same way but not equivalence-checked.
"""

from __future__ import annotations

import json
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fractions import Fraction
from typing import Any

from hwgov.eda.equivalence import synthesized
from hwgov.eda.manifest import rtl_top
from hwgov.power.gatelevel import GateNetlist

GOVERNANCE = (
    "cycle_auth_gate",
    "vcad_hw_telemetry",
    "guaranteeable_mem_ctrl",
    "conf_net_logger",
    "act_telemetry",
)
BASELINES = ("act_tile", "verif_native_tile")
# The netlists Gate 2's gate_level step proves equivalent to their RTL (gates.check_gate_level).
EQUIVALENCE_PROVEN = ("cycle_auth_gate", "vcad_hw_telemetry", "verif_native_tile")
_GATES = ("$_NAND_", "$_NOR_", "$_NOT_")


@dataclass(frozen=True)
class BlockFigures:
    top: str
    cells: int
    gates: int
    flip_flops: int
    transistors: int
    logic_depth: int
    by_type: Mapping[str, int]


def _gate_graph(cells: dict[str, Any]) -> tuple[dict[int, str], dict[str, list[str]]]:
    """Output bit -> the gate driving it, and gate -> the gates driving its inputs."""
    gates = {name: cell for name, cell in cells.items() if cell["type"] in _GATES}
    driver = {b: name for name, cell in gates.items() for b in cell["connections"]["Y"] if isinstance(b, int)}
    fanin = {
        name: [
            driver[b]
            for pin in ("A", "B")
            for b in cell["connections"].get(pin, [])
            if isinstance(b, int) and b in driver
        ]
        for name, cell in gates.items()
    }
    return driver, fanin


def _sinks(cells: dict[str, Any], ports: dict[str, Any]) -> list[int]:
    """Bits ending a combinational path: flip-flop D / E / R inputs and output ports."""
    flops = [
        b
        for cell in cells.values()
        if str(cell["type"]).startswith("$_DFF")
        for pin in ("D", "E", "R")
        for b in cell["connections"].get(pin, [])
        if isinstance(b, int)
    ]
    outs = [b for p in ports.values() if p["direction"] == "output" for b in p["bits"] if isinstance(b, int)]
    return flops + outs


def logic_depth(module: Mapping[str, object]) -> int:
    """Longest input/flip-flop -> output/flip-flop path in generic gates (Kahn's algorithm over the gates)."""
    cells = module["cells"]
    ports = module["ports"]
    assert isinstance(cells, dict)
    assert isinstance(ports, dict)
    driver, fanin = _gate_graph(cells)
    fanout: dict[str, list[str]] = {name: [] for name in fanin}
    for name, preds in fanin.items():
        for p in preds:
            fanout[p].append(name)
    depth = dict.fromkeys(fanin, 1)
    pending = {name: len(preds) for name, preds in fanin.items()}
    ready = deque(name for name, n in pending.items() if n == 0)
    visited = 0
    while ready:
        name = ready.popleft()
        visited += 1
        for succ in fanout[name]:
            depth[succ] = max(depth[succ], depth[name] + 1)
            pending[succ] -= 1
            if pending[succ] == 0:
                ready.append(succ)
    if visited != len(fanin):
        raise ValueError("combinational loop in the netlist")
    return max((depth[driver[b]] for b in _sinks(cells, ports) if b in driver), default=0)


def figures(netlist: GateNetlist) -> BlockFigures:
    doc = json.loads(netlist.netlist.read_text(encoding="utf-8"))
    (module,) = doc["modules"].values()
    by_type = dict(sorted(netlist.cells.items()))
    flops = sum(n for t, n in by_type.items() if t.startswith("$_DFF"))
    gates = sum(n for t, n in by_type.items() if t in _GATES)
    return BlockFigures(
        netlist.top, sum(by_type.values()), gates, flops, netlist.transistors, logic_depth(module), by_type
    )


def block(name: str) -> BlockFigures:
    """Figures of the block's netlist by the equivalence recipe (arithmetic leaves kept, then flattened)."""
    return figures(synthesized(rtl_top(name)))


def _pct(a: int, b: int) -> str:
    return f"{float(Fraction(a, b) * 100):.1f} %"


def report(blocks: Sequence[BlockFigures]) -> tuple[dict[str, object], str]:
    """JSON document and Markdown table: per block figures, governance totals against each baseline."""
    by_name = {b.top: b for b in blocks}
    gov = [by_name[n] for n in GOVERNANCE if n in by_name]
    gov_cells = sum(b.cells for b in gov)
    gov_tr = sum(b.transistors for b in gov)
    gov_ff = sum(b.flip_flops for b in gov)
    comparisons = {}
    for base in BASELINES:
        if base in by_name:
            b = by_name[base]
            comparisons[base] = {
                "cells_ratio": str(Fraction(gov_cells, b.cells)),
                "transistor_ratio": str(Fraction(gov_tr, b.transistors)),
                "flip_flop_ratio": str(Fraction(gov_ff, b.flip_flops)),
            }
    doc: dict[str, object] = {
        "provenance": "[VERIFIED_IN_TOOL] generic CMOS gates (Yosys abc -g cmos2); "
        "absolute area / timing [REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]",
        "blocks": {
            b.top: {
                "cells": b.cells,
                "gates": b.gates,
                "flip_flops": b.flip_flops,
                "transistors": b.transistors,
                "logic_depth": b.logic_depth,
                "by_type": dict(b.by_type),
            }
            for b in blocks
        },
        "governance_total": {"cells": gov_cells, "transistors": gov_tr, "flip_flops": gov_ff},
        "against_baselines": comparisons,
    }
    lines = [
        "# Gate-level overhead of the governance logic [VERIFIED_IN_TOOL]",
        "",
        (
            "Generic two-input CMOS netlists (`synth -flatten; abc -g cmos2`); transistors are Yosys' "
            "`stat -tech cmos` estimate, logic depth the longest register-to-register / port path in gate "
            "levels (the critical path in unit gate delays). No PDK on this host: absolute area and timing "
            "are `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]`."
        ),
        "",
        (
            "Scope: every governance block of the repository against both baseline tiles. Every netlist "
            "comes from the recipe of the equivalence proofs (arithmetic leaves synthesized as kept modules, "
            "then flattened); an area-driven flow without those constraints may shrink them. Only the blocks "
            "marked proven are the very netlists the proofs sign off; the others are synthesized the same "
            "way but not equivalence-checked. `verif_native_tile` contains one `guaranteeable_mem_ctrl` (its "
            "local memory), so that baseline already includes governance logic."
        ),
        "",
        "| block | role | equivalence | cells | gates | flip-flops | transistors | logic depth |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for b in blocks:
        role = "governance" if b.top in GOVERNANCE else "baseline compute tile"
        proven = "proven" if b.top in EQUIVALENCE_PROVEN else "-"
        lines.append(
            f"| `{b.top}` | {role} | {proven} | {b.cells:,} | {b.gates:,} | {b.flip_flops:,} "
            f"| {b.transistors:,} | {b.logic_depth} |"
        )
    lines += [
        "",
        f"Governance total: {gov_cells:,} cells, {gov_tr:,} transistors, {gov_ff:,} flip-flops.",
        "",
    ]
    for base in comparisons:
        b = by_name[base]
        lines.append(
            f"* against `{base}`: {_pct(gov_cells, b.cells)} of its cells, "
            f"{_pct(gov_tr, b.transistors)} of its transistors, "
            f"{_pct(gov_ff, b.flip_flops)} of its flip-flops"
        )
    return doc, "\n".join(lines) + "\n"
