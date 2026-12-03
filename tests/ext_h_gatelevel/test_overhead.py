"""The gate-level overhead report of Extension H (ARCHITECTURE.md §20.2).

* logic depth is the longest gate path between flip-flops / ports (checked on a hand-built netlist);
* on the real netlists every block is gates plus flip-flops only, the transistor estimate is positive, and the
  report compares the governance blocks with both baseline compute tiles, names what it cannot establish and
  marks as equivalence-proven only the netlists the gate-level proofs sign off.
"""

from __future__ import annotations

import pytest

from hwgov.eda import overhead


def _gate(kind: str, ins: list[int], out: int) -> dict[str, object]:
    pins = dict(zip(("A", "B"), ins, strict=False))
    return {
        "type": kind,
        "port_directions": {**dict.fromkeys(pins, "input"), "Y": "output"},
        "connections": {**{p: [b] for p, b in pins.items()}, "Y": [out]},
    }


def test_logic_depth_is_the_longest_register_to_register_gate_path() -> None:
    # in(2) -> NAND(3) -> NOT(4) -> NOR(5) -> D of a flip-flop; a second, shorter path in(2) -> NOT(6) -> out
    module = {
        "ports": {"i": {"direction": "input", "bits": [2]}, "o": {"direction": "output", "bits": [6]}},
        "cells": {
            "g1": _gate("$_NAND_", [2, 7], 3),
            "g2": _gate("$_NOT_", [3], 4),
            "g3": _gate("$_NOR_", [4, 2], 5),
            "g4": _gate("$_NOT_", [2], 6),
            "ff": {
                "type": "$_DFF_P_",
                "port_directions": {"C": "input", "D": "input", "Q": "output"},
                "connections": {"C": [8], "D": [5], "Q": [7]},
            },
        },
    }
    assert overhead.logic_depth(module) == 3


@pytest.mark.rtl
def test_report_on_the_synthesized_blocks() -> None:
    blocks = [overhead.block(n) for n in (*overhead.GOVERNANCE, *overhead.BASELINES)]
    doc, markdown = overhead.report(blocks)
    for b in blocks:
        assert b.cells == b.gates + b.flip_flops  # generic gates and flip-flops only
        assert b.transistors > 0 and 0 < b.logic_depth < 1_000
    against = doc["against_baselines"]
    assert isinstance(against, dict) and set(against) == set(overhead.BASELINES)
    assert "[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]" in markdown
    # Only the netlists the gate_level proofs sign off are marked proven (gates.check_gate_level proves them).
    rows = [row for row in markdown.splitlines() if row.startswith("| `")]
    proven = {row.split("`")[1] for row in rows if "| proven |" in row}
    assert len(rows) == len(blocks)
    assert proven == set(overhead.EQUIVALENCE_PROVEN) < {b.top for b in blocks}
