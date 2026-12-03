"""Structural isolation of the untrusted host in gov_compose_top (specs/gov_contracts.json, MMIO.S1).

A bit-level dependency graph of the flattened design (the GEMM-laundering auditor's graph, ``hwgov.audit``) is
searched forward from every untrusted host input. The only sanctioned route from the host into the lease gate
is the workload-declaration register (``wl_valid_q`` / ``wl_class_q``): the declared class selects which quota
a cycle is charged to, and its influence is bounded semantically by C1 (Lean, SMT, SymbiYosys). The search
therefore stops at those register bits and must not reach any other state of the gate (key register, lease
counters, replay window, receiver, tamper latch), the guarantee processor's active-tenant register or the
telemetry key. Absence of a path is a sound structural argument: a signal with no path to a register cannot
influence it.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from hwgov.audit.netlist import Graph, build_graph, synthesize_netlist
from hwgov.eda.manifest import RtlTop, rtl_top
from hwgov.sim.toolchain import repo_root

UNTRUSTED_INPUTS = (
    "mmio_we",
    "mmio_addr",
    "mmio_wdata",
    "dp_issue",
    "dp_clk_en",
    "gm_clk_en",
    "net_clk_en",
    "gm_rst_n",
    "net_rst_n",
    "log_ready",
    "eg_ready",
    "rcpt_raddr",
)
SANCTIONED_CUTS = ("wl_valid_q", "wl_class_q")
PROTECTED_PREFIXES = ("u_gate.", "tenant_q", "g_tel.u_tel.key_q")


@dataclass(frozen=True)
class IsolationReport:
    reached: tuple[str, ...]  # protected nets reached from an untrusted input (empty = isolated)
    protected_bits: int
    explored_nodes: int

    @property
    def isolated(self) -> bool:
        return not self.reached


def _net_bits(netlist: dict[str, object], top: str) -> dict[str, list[int]]:
    modules = netlist["modules"]
    assert isinstance(modules, dict)
    nets = modules[top]["netnames"]
    return {name: [b for b in net["bits"] if isinstance(b, int)] for name, net in nets.items()}


def check_isolation(
    top: RtlTop | None = None,
    *,
    work: Path | None = None,
    untrusted: Iterable[str] = UNTRUSTED_INPUTS,
    cuts: Iterable[str] = SANCTIONED_CUTS,
    protected: Iterable[str] = PROTECTED_PREFIXES,
) -> IsolationReport:
    design = top or rtl_top("gov_compose_top")
    netlist = synthesize_netlist(design, work)
    graph = build_graph(netlist, design.name)
    bits = _net_bits(netlist, design.name)
    cut_bits = {b for name in cuts for b in bits.get(name, [])}
    if not cut_bits:
        raise ValueError("the sanctioned cut registers were not found in the netlist")
    protected_bits: dict[int, str] = {}
    for name, net in bits.items():
        if name.startswith(tuple(protected)):
            for b in net:
                protected_bits.setdefault(b, name)
    starts = [b for name in untrusted for b in graph.inputs.get(name, []) if isinstance(b, int)]
    if not starts:
        raise ValueError("no untrusted input found")
    return _search(graph, starts, cut_bits, protected_bits)


def _search(
    graph: Graph, starts: list[int], cut_bits: set[int], protected_bits: dict[int, str]
) -> IsolationReport:
    seen: set[object] = set(starts)
    queue: deque[object] = deque(starts)
    reached: set[str] = set()
    while queue:
        node = queue.popleft()
        if isinstance(node, int) and node in protected_bits:
            reached.add(protected_bits[node])
        for dst, _kind in graph.succ.get(node, []):  # type: ignore[call-overload]
            if dst in seen or (isinstance(dst, int) and dst in cut_bits):
                continue
            seen.add(dst)
            queue.append(dst)
    return IsolationReport(tuple(sorted(reached)), len(protected_bits), len(seen))


def gate_port_contract() -> Path:
    return repo_root() / "formal" / "contracts" / "gate_port_contract.svh"


@dataclass(frozen=True)
class WiringReport:
    named: tuple[str, ...]  # ports of cycle_auth_gate that the port contract names
    mismatched: tuple[str, ...]  # ... whose net is not the same-named port net of the core instance

    @property
    def straight(self) -> bool:
        return bool(self.named) and not self.mismatched


def check_contract_wiring(
    top: RtlTop | None = None, *, work: Path | None = None, instance: str = "u_core"
) -> WiringReport:
    """The gate's port contract is proved of cycle_lease_core's ports (formal/cycle_lease_core.sby) and
    assumed of cycle_auth_gate's ports (formal/gov_compose.sby). That transfer is sound only if every gate
    port the contract names is, after elaboration, the very net of the same-named port of the core instance
    (inputs reach the core unchanged, outputs leave it unchanged)."""
    design = top or rtl_top("cycle_auth_gate")
    netlist = synthesize_netlist(design, work)
    modules = netlist["modules"]
    assert isinstance(modules, dict)
    ports = modules[design.name]["ports"]
    text = re.sub(r"//[^\n]*", "", gate_port_contract().read_text(encoding="utf-8"))
    named = sorted(p for p in ports if re.search(rf"\b{re.escape(p)}\b", text))
    bits = _net_bits(netlist, design.name)
    mismatched = [p for p in named if not bits.get(p) or bits.get(p) != bits.get(f"{instance}.{p}")]
    return WiringReport(tuple(named), tuple(mismatched))


OBSERVER_PROTECTED = ("u_gate.", "u_gm.", "u_log.", "tenant_q", "wl_valid_q", "wl_class_q", "net_", "ops_q")
_FF_TYPES = ("$dff", "$adff", "$sdff", "$dffe", "$adffe", "$sdffe", "$aldff", "$dffsr", "$ff")


def check_observer(
    top: RtlTop | None = None, *, work: Path | None = None, instance: str = "g_tel.u_tel."
) -> IsolationReport:
    """TEL.G2: no register of the telemetry instance reaches the gate, the memory controller, the logger or
    the host-visible control registers (its outputs end at the receipt port and the MMIO read mux)."""
    design = top or rtl_top("gov_compose_top")
    netlist = synthesize_netlist(design, work)
    graph = build_graph(netlist, design.name)
    modules = netlist["modules"]
    assert isinstance(modules, dict)
    cells = modules[design.name]["cells"]
    starts: list[int] = []
    for name, cell in cells.items():
        if instance in name and str(cell["type"]).startswith(_FF_TYPES):
            starts += [b for b in cell["connections"].get("Q", []) if isinstance(b, int)]
    if not starts:
        raise ValueError(f"no register of {instance!r} found")
    protected_bits: dict[int, str] = {}
    for name, net in _net_bits(netlist, design.name).items():
        if name.startswith(OBSERVER_PROTECTED):
            for b in net:
                protected_bits.setdefault(b, name)
    return _search(graph, starts, set(), protected_bits)
