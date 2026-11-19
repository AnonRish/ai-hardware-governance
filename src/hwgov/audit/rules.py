"""GEMM-laundering, offload and bypass rules evaluated on the typed netlist graph.

R1 no-export      : no primary output / inter-chip link is reachable from dynamic-matmul operands or
                    results, internal activations or weights, except through a ``token_out`` register.
R2 no-injection   : no data path from a data-carrying primary input into a dynamic-matmul operand or
                    result (or an activation) that bypasses the weight store (address-only influence ok).
R3 no-debug       : no JTAG/TAP/scan/debug/BIST port in a production build.
R4 authenticated  : every write-enable of a ``weight_mem`` store is gated by an ``auth_state`` FSM;
                    read-only (hardwired) weight stores pass by construction.
R5 egress budget  : data-carrying output bits (outputs in the cone of sensitive state) <= budget.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field

from hwgov.audit.netlist import DATA, Graph, Node

SENSITIVE = frozenset({"dyn_operand", "dyn_result", "activation", "weight_mem", "weight_rom"})
INJECTION_TARGETS = frozenset({"dyn_operand", "dyn_result", "activation"})
WEIGHT_STORES = frozenset({"weight_mem", "weight_rom"})
CUT = frozenset({"token_out"})
DEBUG_PORT = re.compile(
    r"(^|_)(jtag|tck|tms|tdi|tdo|trst|trst_n|tap|scan|dbg|debug|bist|test_mode|test_en)(_|$|\d)", re.I
)


@dataclass(frozen=True)
class AuditPolicy:
    """Design-specific audit policy."""

    clock_reset_inputs: frozenset[str] = frozenset({"clk", "rst_n"})
    control_inputs: frozenset[str] = frozenset()
    max_data_egress_bits: int | None = None
    allow_test_ports: bool = False


@dataclass
class Finding:
    message: str
    path: list[str] = field(default_factory=list)


@dataclass
class RuleResult:
    rule_id: str
    title: str
    status: str  # PASS | FAIL | INFO
    findings: list[Finding] = field(default_factory=list)


def _reconstruct(parents: dict[Node, Node | None], end: Node, graph: Graph, limit: int = 40) -> list[str]:
    path: list[str] = []
    cursor: Node | None = end
    while cursor is not None and len(path) < limit:
        if not (isinstance(cursor, str) and cursor.startswith("cell:")):
            path.append(graph.label(cursor))
        cursor = parents.get(cursor)
    path.reverse()
    return path


def _forward(
    graph: Graph,
    sources: Iterable[Node],
    *,
    kinds: frozenset[str] | None,
    stop: set[Node],
) -> dict[Node, Node | None]:
    """Multi-source BFS; nodes in ``stop`` are reached but not expanded (unless they are sources)."""
    parents: dict[Node, Node | None] = {}
    queue: deque[Node] = deque()
    for src in sources:
        if src not in parents:
            parents[src] = None
            queue.append(src)
    while queue:
        node = queue.popleft()
        if parents[node] is not None and node in stop:
            continue
        for nxt, kind in graph.succ.get(node, ()):
            if kinds is not None and kind not in kinds:
                continue
            if nxt not in parents:
                parents[nxt] = node
                queue.append(nxt)
    return parents


def _backward_reaches(graph: Graph, sources: Iterable[Node], targets: set[Node]) -> bool:
    seen: set[Node] = set(sources)
    queue: deque[Node] = deque(seen)
    while queue:
        node = queue.popleft()
        if node in targets:
            return True
        for prv, _kind in graph.pred.get(node, ()):
            if prv not in seen:
                seen.add(prv)
                queue.append(prv)
    return False


def rule_r1_no_export(graph: Graph) -> RuleResult:
    result = RuleResult("R1", "No export of dynamic-matmul operands/results, activations or weights", "PASS")
    cut = graph.nodes_of(CUT)
    parents = _forward(graph, graph.nodes_of(SENSITIVE), kinds=None, stop=cut)
    sinks: dict[str, list[Node]] = {f"port {name}": bits for name, bits in graph.outputs.items()}
    for node in graph.nodes_of(frozenset({"chip_link"})):
        sinks[f"link {graph.label(node)}"] = [node]
    for sink_name, bits in sorted(sinks.items()):
        for bit in bits:
            if bit in parents and bit not in cut:
                origin: Node = bit
                while parents.get(origin) is not None:
                    parent = parents[origin]
                    assert parent is not None
                    origin = parent
                classes = "/".join(c for c in graph.classes_of(origin) if c in SENSITIVE) or "sensitive"
                path = _reconstruct(parents, bit, graph)
                result.findings.append(
                    Finding(
                        f"{sink_name} carries or derives from {classes} state {graph.label(origin)}", path
                    )
                )
                result.status = "FAIL"
                break
    return result


def rule_r2_no_injection(graph: Graph, policy: AuditPolicy) -> RuleResult:
    result = RuleResult("R2", "No data path from inputs into dynamic-matmul operands/results", "PASS")
    excluded = policy.clock_reset_inputs | policy.control_inputs
    targets = graph.nodes_of(INJECTION_TARGETS)
    stores = graph.nodes_of(WEIGHT_STORES)
    for port, bits in sorted(graph.inputs.items()):
        if port in excluded:
            continue
        parents = _forward(graph, bits, kinds=frozenset({DATA}), stop=stores)
        for node in parents:
            if node in targets:
                path = _reconstruct(parents, node, graph)
                classes = ",".join(graph.classes_of(node))
                result.findings.append(
                    Finding(f"input {port} drives {classes} {graph.label(node)} through a data path", path)
                )
                result.status = "FAIL"
                break
    return result


def rule_r3_no_debug(graph: Graph, policy: AuditPolicy) -> RuleResult:
    result = RuleResult("R3", "No JTAG/scan/debug/BIST ports in a production build", "PASS")
    for port in sorted({*graph.inputs, *graph.outputs}):
        if DEBUG_PORT.search(port):
            if policy.allow_test_ports:
                result.findings.append(
                    Finding(f"test/debug port {port} present (allowed by policy: DFT build)")
                )
                if result.status == "PASS":
                    result.status = "INFO"
            else:
                result.findings.append(Finding(f"test/debug port {port} present"))
                result.status = "FAIL"
    return result


def rule_r4_authenticated_weights(graph: Graph) -> RuleResult:
    result = RuleResult("R4", "Weight stores are read-only or gated by an authentication FSM", "PASS")
    stores = [m for m in graph.memories.values() if m.hw_class == "weight_mem"]
    roms = graph.nodes_of(frozenset({"weight_rom"}))
    auth = graph.nodes_of(frozenset({"auth_state"}))
    if not stores and not roms:
        result.status = "INFO"
        result.findings.append(Finding("no tagged weight store found (nothing to authenticate)"))
    for store in stores:
        if store.write_ports == 0:
            result.findings.append(Finding(f"weight store {store.name} is read-only"))
            continue
        if _backward_reaches(graph, store.write_enable_bits, auth):
            result.findings.append(Finding(f"weight store {store.name} writes are gated by the auth FSM"))
        else:
            result.status = "FAIL"
            result.findings.append(
                Finding(f"weight store {store.name} is writable without an auth_state-gated write enable")
            )
    if roms:
        result.findings.append(Finding(f"{len(roms)} hardwired weight-ROM bits (no write path)"))
    return result


def rule_r5_egress(graph: Graph, policy: AuditPolicy) -> tuple[RuleResult, dict[str, int], dict[str, int]]:
    result = RuleResult("R5", "Data egress within the declared token budget", "PASS")
    reached = _forward(graph, graph.nodes_of(SENSITIVE | CUT), kinds=None, stop=set())
    data_outputs: dict[str, int] = {}
    control_outputs: dict[str, int] = {}
    for port, bits in sorted(graph.outputs.items()):
        if any(bit in reached for bit in bits):
            data_outputs[port] = len(bits)
        else:
            control_outputs[port] = len(bits)
    total = sum(data_outputs.values())
    if policy.max_data_egress_bits is not None and total > policy.max_data_egress_bits:
        result.status = "FAIL"
        result.findings.append(
            Finding(
                f"{total} data-carrying output bits per cycle exceed the budget of "
                f"{policy.max_data_egress_bits}"
            )
        )
    else:
        result.findings.append(Finding(f"{total} data-carrying output bits per cycle: {data_outputs}"))
    return result, data_outputs, control_outputs
