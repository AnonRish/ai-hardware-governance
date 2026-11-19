"""Yosys JSON netlist -> typed bit-level dependency graph for the GEMM-laundering auditor.

Nodes are net bits (Yosys bit ids), per-cell hub nodes (``cell:<name>``) for wide all-to-all cells,
and one node per memory (``mem:<name>``). Every edge carries a kind:

* ``data``    — the value of the source flows into the value of the destination;
* ``control`` — the source selects/enables/clocks/resets (mux select, flop enable, write enable);
* ``address`` — the source only chooses *which* memory word is read or written;
* ``index``   — the source only chooses *which* slice of a vector is selected (``$shiftx`` B port).

The graph is a sound structural over-approximation of information flow: if no path exists, no
information can flow at the gate level. (A path may exist where no flow is possible; then the auditor
reports a conservative finding with the witness path for human review.)
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from hwgov.eda.manifest import RtlTop
from hwgov.sim.toolchain import Toolchain, repo_root

Node = int | str
DATA, CONTROL, ADDRESS, INDEX = "data", "control", "address", "index"

_FF_PREFIXES = ("$dff", "$adff", "$sdff", "$aldff", "$ff", "$dffsr", "$dlatch", "$adlatch", "$dlatchsr")
_BITWISE = frozenset({"$and", "$or", "$xor", "$xnor", "$not", "$pos", "$bweqx", "$buf"})
_IGNORED = frozenset({"$scopeinfo", "$print", "$check", "$assert", "$assume", "$cover", "$live", "$fair"})
_MEM_PORT_KIND = {
    "WR_DATA": DATA,
    "WR_ADDR": ADDRESS,
    "WR_EN": CONTROL,
    "WR_CLK": CONTROL,
    "RD_ADDR": ADDRESS,
    "RD_EN": CONTROL,
    "RD_CLK": CONTROL,
    "RD_ARST": CONTROL,
    "RD_SRST": CONTROL,
}


@dataclass
class MemoryInfo:
    name: str
    node: str
    hw_class: str | None
    write_ports: int
    write_enable_bits: list[int]


@dataclass
class Graph:
    """Typed dependency graph of one flattened module."""

    top: str
    succ: dict[Node, list[tuple[Node, str]]] = field(default_factory=lambda: defaultdict(list))
    pred: dict[Node, list[tuple[Node, str]]] = field(default_factory=lambda: defaultdict(list))
    names: dict[Node, str] = field(default_factory=dict)
    # Tag membership: a node may carry several classes (e.g. a result register that drives a link).
    tagged: dict[str, set[Node]] = field(default_factory=lambda: defaultdict(set))
    inputs: dict[str, list[Node]] = field(default_factory=dict)
    outputs: dict[str, list[Node]] = field(default_factory=dict)
    memories: dict[str, MemoryInfo] = field(default_factory=dict)
    cell_count: int = 0

    def add_edge(self, src: Node, dst: Node, kind: str) -> None:
        self.succ[src].append((dst, kind))
        self.pred[dst].append((src, kind))

    def label(self, node: Node) -> str:
        if isinstance(node, str):
            return node
        return self.names.get(node, f"<bit {node}>")

    def nodes_of(self, classes: frozenset[str]) -> set[Node]:
        out: set[Node] = set()
        for cls in classes:
            out |= self.tagged.get(cls, set())
        return out

    def classes_of(self, node: Node) -> list[str]:
        return sorted(cls for cls, members in self.tagged.items() if node in members)


def _bits(values: list[int | str]) -> list[int]:
    """Keep only real net bits (drop constants "0"/"1"/"x"/"z")."""
    return [b for b in values if isinstance(b, int)]


def _name_rank(name: str, attributes: dict[str, object], is_port: bool) -> int:
    if "hwgov_class" in attributes:
        return 0
    if is_port:
        return 1
    if not name.startswith("$"):
        return 2
    return 3


def build_graph(netlist: dict[str, object], top: str) -> Graph:
    """Build the typed graph for module ``top`` of a parsed Yosys JSON netlist."""
    modules = netlist["modules"]
    assert isinstance(modules, dict)
    module = modules[top]
    graph = Graph(top)

    ports: dict[str, dict[str, object]] = module["ports"]
    for port_name, port in ports.items():
        bits = _bits(port["bits"])  # type: ignore[arg-type]
        (graph.inputs if port["direction"] == "input" else graph.outputs)[port_name] = list(bits)

    ranks: dict[int, int] = {}
    netnames: dict[str, dict[str, object]] = module["netnames"]
    for net_name, net in netnames.items():
        attributes = net.get("attributes", {})
        assert isinstance(attributes, dict)
        rank = _name_rank(net_name, attributes, net_name in ports)
        hw_class = attributes.get("hwgov_class")
        net_bits = cast("list[int | str]", net["bits"])
        for idx, bit in enumerate(net_bits):
            if not isinstance(bit, int):
                continue
            if hw_class:
                graph.tagged[str(hw_class)].add(bit)
            if bit not in ranks or rank < ranks[bit]:
                ranks[bit] = rank
                graph.names[bit] = f"{net_name}[{idx}]"

    cells: dict[str, dict[str, object]] = module["cells"]
    for cell_name, cell in cells.items():
        if str(cell["type"]) not in _IGNORED:
            graph.cell_count += 1
            _add_cell(graph, cell_name, cell)
    return graph


def _add_cell(graph: Graph, cell_name: str, cell: dict[str, object]) -> None:
    """Dispatch one cell to the edge model of its type."""
    ctype = str(cell["type"])
    conns: dict[str, list[int | str]] = cell["connections"]  # type: ignore[assignment]
    dirs: dict[str, str] = cell.get("port_directions", {})  # type: ignore[assignment]
    if ctype.startswith("$mem"):
        _add_memory(graph, cell_name, cell, conns)
    elif ctype.startswith(_FF_PREFIXES):
        _add_flop(graph, cell_name, conns, dirs)
    elif ctype == "$mux":
        _add_mux(graph, cell_name, conns)
    elif ctype == "$pmux":
        _add_pmux(graph, cell_name, conns)
    elif ctype in _BITWISE:
        _add_bitwise(graph, conns, dirs)
    else:
        _add_hub(graph, cell_name, conns, dirs, {"B": INDEX} if ctype == "$shiftx" else {})


def _add_memory(
    graph: Graph, cell_name: str, cell: dict[str, object], conns: dict[str, list[int | str]]
) -> None:
    attributes = cell.get("attributes", {})
    parameters = cell.get("parameters", {})
    assert isinstance(attributes, dict)
    assert isinstance(parameters, dict)
    memid = str(parameters.get("MEMID", cell_name)).lstrip("\\")
    node = f"mem:{memid}"
    hw_class = attributes.get("hwgov_class")
    if hw_class:
        graph.tagged[str(hw_class)].add(node)
    wr_ports = int(str(parameters.get("WR_PORTS", "0")), 2) if parameters.get("WR_PORTS") is not None else 0
    for port, kind in _MEM_PORT_KIND.items():
        for bit in _bits(conns.get(port, [])):
            if port.startswith("WR_"):
                graph.add_edge(bit, node, kind)
            else:
                for out in _bits(conns.get("RD_DATA", [])):
                    graph.add_edge(bit, out, kind)
    for out in _bits(conns.get("RD_DATA", [])):
        graph.add_edge(node, out, DATA)
    graph.memories[memid] = MemoryInfo(
        memid, node, str(hw_class) if hw_class else None, wr_ports, _bits(conns.get("WR_EN", []))
    )


def _add_flop(graph: Graph, cell_name: str, conns: dict[str, list[int | str]], dirs: dict[str, str]) -> None:
    d_bits, q_bits = conns.get("D", []), conns.get("Q", [])
    for d_bit, q_bit in zip(d_bits, q_bits, strict=False):
        if isinstance(d_bit, int) and isinstance(q_bit, int):
            graph.add_edge(d_bit, q_bit, DATA)
    hub = f"cell:{cell_name}:ctl"
    has_control = False
    for port, bits in conns.items():
        if port in ("D", "Q") or dirs.get(port) == "output":
            continue
        for bit in _bits(bits):
            graph.add_edge(bit, hub, CONTROL)
            has_control = True
    if has_control:
        for q_bit in _bits(q_bits):
            graph.add_edge(hub, q_bit, CONTROL)


def _add_mux(graph: Graph, cell_name: str, conns: dict[str, list[int | str]]) -> None:
    y_bits = conns.get("Y", [])
    for port in ("A", "B"):
        for src, dst in zip(conns.get(port, []), y_bits, strict=False):
            if isinstance(src, int) and isinstance(dst, int):
                graph.add_edge(src, dst, DATA)
    hub = f"cell:{cell_name}:sel"
    for bit in _bits(conns.get("S", [])):
        graph.add_edge(bit, hub, CONTROL)
    for dst in _bits(y_bits):
        graph.add_edge(hub, dst, CONTROL)


def _add_pmux(graph: Graph, cell_name: str, conns: dict[str, list[int | str]]) -> None:
    y_bits = conns.get("Y", [])
    width = len(y_bits)
    a_bits = conns.get("A", [])
    b_bits = conns.get("B", [])
    for i, dst in enumerate(y_bits):
        if not isinstance(dst, int):
            continue
        if i < len(a_bits) and isinstance(a_bits[i], int):
            graph.add_edge(a_bits[i], dst, DATA)
        for k in range(len(b_bits) // max(width, 1)):
            src = b_bits[k * width + i]
            if isinstance(src, int):
                graph.add_edge(src, dst, DATA)
    hub = f"cell:{cell_name}:sel"
    for bit in _bits(conns.get("S", [])):
        graph.add_edge(bit, hub, CONTROL)
    for dst in _bits(y_bits):
        graph.add_edge(hub, dst, CONTROL)


def _add_bitwise(graph: Graph, conns: dict[str, list[int | str]], dirs: dict[str, str]) -> None:
    outputs = [p for p, d in dirs.items() if d == "output"] or ["Y"]
    for out_port in outputs:
        y_bits = conns.get(out_port, [])
        for port, bits in conns.items():
            if port in outputs or not bits:
                continue
            for i, dst in enumerate(y_bits):
                src = bits[min(i, len(bits) - 1)]
                if isinstance(src, int) and isinstance(dst, int):
                    graph.add_edge(src, dst, DATA)


def _add_hub(
    graph: Graph,
    cell_name: str,
    conns: dict[str, list[int | str]],
    dirs: dict[str, str],
    port_kinds: dict[str, str],
) -> None:
    """All-to-all dependency through a per-cell hub node (keeps edge count linear in width)."""
    outputs = [p for p, d in dirs.items() if d == "output"] or ["Y"]
    hubs: dict[str, str] = {}
    for port, bits in conns.items():
        if port in outputs:
            continue
        kind = port_kinds.get(port, DATA)
        hub = hubs.setdefault(kind, f"cell:{cell_name}:{kind}")
        for bit in _bits(bits):
            graph.add_edge(bit, hub, kind)
    for kind, hub in hubs.items():
        for out_port in outputs:
            for dst in _bits(conns.get(out_port, [])):
                graph.add_edge(hub, dst, DATA if kind == DATA else kind)


def synthesize_netlist(top: RtlTop, work: Path | None = None) -> dict[str, object]:
    """Elaborate ``top`` with Yosys (proc, flatten, memory_collect, opt_clean) and load its JSON."""
    workdir = work or (
        repo_root() / "build" / "audit" / f"{top.name}{'-' + '-'.join(top.defines) if top.defines else ''}"
    )
    files = " ".join(f'"{p.as_posix()}"' for p in top.paths())
    defines = " ".join(f"-D{d}" for d in top.defines)
    chparams = " ".join(f"-chparam {k} {v}" for k, v in sorted(top.parameters.items()))
    script = "\n".join(
        [
            f"read_verilog -sv -noautowire {defines} {files}",
            f"hierarchy -check -top {top.name} {chparams}",
            "proc",
            "flatten",
            "memory_collect",
            "opt_clean",
            "write_json netlist.json",
        ]
    )
    Toolchain.discover().run_yosys(script, workdir, log_name="audit_netlist.log")
    loaded = json.loads((workdir / "netlist.json").read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded
