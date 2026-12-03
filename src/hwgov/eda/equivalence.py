"""RTL-versus-netlist formal equivalence of the governance blocks (Extension H, ARCHITECTURE.md §20).

``eqy`` is not installed on this host (``[UNAVAILABLE_IN_ENV]``), so the check is the native Yosys flow the
specification names: the RTL is elaborated as *gold* (``proc``, ``flatten``, memories mapped to
flip-flops), the synthesized generic-gate netlist (``hwgov.power.gatelevel.synthesize``: ``synth -flatten;
abc -g cmos2``) is read back as *gate*, ``equiv_make`` pairs every port and every RTL-named net that survived
synthesis - registers included, since synthesis keeps public names, and wires that synthesis narrowed split
into bits so that they pair too - and ``equiv_simple`` (the combinational pairs) then ``equiv_induct`` (the
registers, one time step) prove the pairs (``async2sync`` first: the asynchronous resets become the
equivalent synchronous form on both sides, so the SAT models see them). ``equiv_status -assert`` fails on any
unproven pair. A synthesis that strips or alters a stall register, an anti-replay store or a tamper latch
leaves an unproven pair on that register or on the outputs it drives (checklist item #27 plants such a change
and checks it is caught).

**Compositional for the arithmetic.** SAT does not prove an ABC-restructured SHA-256 round or binary32 adder
equal to its RTL in hours when the whole datapath is one cone (measured: a five-operand carry-save tree
against a ripple chain; a floating-point adder with two barrel shifters). The proof is therefore split in two,
both halves formal:

1. *the block around its arithmetic leaves* (``check``): the block is synthesized with the leaves
   (``ARITHMETIC_LEAVES``) kept as separate modules, the gold side instantiates *those same leaf netlists*,
   and on both sides every leaf instance is then cut out (``_cut_leaves``): its outputs become inputs shared
   by gold and gate, its inputs outputs that must be proven equal. The proof covers everything around the
   leaves - every governance register, latch, counter and handshake;
2. *each leaf netlist against its own RTL* (``check_leaf``): the leaves keep every operator's output as a
   named net (``(* keep *)``: partial sums, aligned and normalised significands, leading-zero count, rounded
   significand), so each pair's cone is a single adder, shifter or comparator, which SAT proves quickly.

Substituting a leaf's RTL for its proven-equivalent netlist inside the block preserves equivalence, so 1 and 2
together give the block's netlist against the block's RTL.

**What is proved, and what completes it.** ``equiv_induct`` uses Yosys' inductive notion of equivalence: gold
and gate cannot diverge once every paired net agrees. ``cosimulate`` checks the start - the netlist
(``gatesim``) against the RTL (CXXRTL) from reset on random cycles, every output compared after every edge.
Unpaired internal nets are not claimed equal; every output port is paired.

**What the SAT model cannot see: clocks.** Yosys' SAT model steps every flip-flop of both designs together
and ignores what drives its clock pin, so a flip-flop moved to another clock (a data signal, the falling
edge) would pass the proof. ``structural_offenders`` closes that gap before any proof: every flip-flop of the
gate netlist must take its clock pin straight from its module's ``clk`` port on the rising edge (every
governance ``always_ff`` is ``posedge clk``), every kept-leaf instance must receive that clock, and there must
be no other state element (latch, coarse-grained cell) and no unknown cell. An offender rejects the netlist
without a proof; checklist item #27 plants a tamper latch clocked from ``floor_we``, which the proof alone
would accept.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import random
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from hwgov.eda.manifest import RtlTop
from hwgov.power.gatelevel import GateNetlist, synthesize
from hwgov.sim.toolchain import Toolchain, ToolchainError, repo_root

RECIPE = "equiv-6: gold proc+flatten+memory, gate read_json+flatten, kept leaves cut (expose -evert) on both, narrowed wires split; equiv_make; async2sync; equiv_simple -seq 0; equiv_induct -seq 1"  # noqa: E501
LEAF_RECIPE = "leaf-2: gold leaf RTL proc+flatten+memory; gate the leaf module of the block's netlist; equiv_make; async2sync; equiv_simple -seq 0; equiv_induct -seq 1"  # noqa: E501

# Arithmetic leaf modules (one module per file): kept as separate modules in synthesis, shared in the proof.
ARITHMETIC_LEAVES: dict[str, str] = {
    "sha256_core": "rtl/common/sha256_core.sv",
    "fp32_add": "rtl/compute/fp32_add.sv",
    "fp32_from_int": "rtl/compute/fp32_from_int.sv",
}

CLOCK = "clk"
# The combinational cells of Yosys' fine-grained gate library (``abc -g cmos2`` emits NAND / NOR / NOT).
_GATE_NAMES = ("BUF", "NOT", "AND", "NAND", "OR", "NOR", "XOR", "XNOR", "ANDNOT", "ORNOT", "MUX", "NMUX")
_GATES = frozenset(f"$_{g}_" for g in (*_GATE_NAMES, "AOI3", "OAI3", "AOI4", "OAI4"))
# Its flip-flops ($_DFF_P_, $_DFFE_PN0P_, $_SDFF_PN0_, ...): the first letter of the suffix is the clock edge.
_FLIP_FLOP = re.compile(r"^\$_(?:DFF|DFFE|SDFF|SDFFE|SDFFCE|DFFSR|DFFSRE|ALDFF|ALDFFE)_([PN])[PN01]*_$")

_FOUND = re.compile(r"Found (\d+) \$equiv cells in equiv:")
_OF = re.compile(r"Of those cells (\d+) are proven and (\d+) are unproven\.")
# "Unproven $equiv <cell>: \<net>_gold [<bit>] \<net>_gate [<bit>]" (no index on a one-bit net): the gold net.
_UNPROVEN = re.compile(r"^\s*Unproven \$equiv \S+: \\?(\S+?)_gold(?: \[\d+\])?\s", re.MULTILINE)
_UNPROVEN_LINE = re.compile(r"^\s*Unproven \$equiv ", re.MULTILINE)


def leaves_of(top: RtlTop) -> tuple[str, ...]:
    return tuple(module for module, path in ARITHMETIC_LEAVES.items() if path in top.files)


def synthesized(top: RtlTop) -> GateNetlist:
    """The generic-gate netlist of ``top``, arithmetic leaves kept (cached by ``synthesize``)."""
    return synthesize(top.name, top.paths(), top.parameters, keep_hierarchy=leaves_of(top))


def work_dir(name: str) -> Path:
    return repo_root() / "build" / "equiv" / name


@dataclass(frozen=True)
class EquivResult:
    top: str
    netlist: Path
    equiv_cells: int
    proven: int
    unproven: tuple[str, ...]  # gold-side net of every unproven pair
    seconds: float
    log: Path
    shared_leaves: tuple[str, ...] = ()
    structural: tuple[str, ...] = ()  # ``structural_offenders`` of the gate netlist (then no proof was run)

    @property
    def equivalent(self) -> bool:
        return (
            self.equiv_cells > 0
            and not self.unproven
            and self.proven == self.equiv_cells
            and not self.structural
        )


def _net_name(module: dict[str, object], bits: object) -> str:
    """A readable name for the net on ``bits`` (a cell pin's connection)."""
    nets = module["netnames"]
    assert isinstance(nets, dict)
    if isinstance(bits, list) and len(bits) == 1:
        named = sorted(
            (n["hide_name"], name) for name, n in nets.items() if bits[0] in n["bits"] and len(n["bits"]) == 1
        )
        if named:
            return str(named[0][1])
    return f"net {bits}"


def structural_offenders(netlist: Path) -> tuple[str, ...]:
    """What the SAT proof cannot see, checked on every module of a gate netlist: each flip-flop clocked by
    the module's ``clk`` port on the rising edge, each kept-leaf instance given that clock, no other state
    element and no unknown cell. Returns one ``module.cell: reason`` per offender."""
    doc = json.loads(netlist.read_text(encoding="utf-8"))
    modules = doc["modules"]
    offenders = []
    for name, module in modules.items():
        port = module["ports"].get(CLOCK)
        clock = port["bits"] if port is not None and port["direction"] == "input" else None
        for cell_name, cell in module["cells"].items():
            kind, pins, where = cell["type"], cell["connections"], f"{name}.{cell_name}"
            if kind in _GATES or kind == "$scopeinfo":  # $scopeinfo: a scope record, no pins
                if kind == "$scopeinfo" and pins:
                    offenders.append(f"{where}: $scopeinfo with connections")
                continue
            if kind in modules:  # an instance of a kept leaf
                if CLOCK in pins and (clock is None or pins[CLOCK] != clock):
                    offenders.append(f"{where}: {kind} instance clocked by {_net_name(module, pins[CLOCK])}")
                continue
            flip_flop = _FLIP_FLOP.match(kind)
            if flip_flop is None:
                offenders.append(f"{where}: {kind} is neither a gate nor a flip-flop")
            elif flip_flop.group(1) != "P":
                offenders.append(f"{where}: {kind} clocks on the falling edge")
            elif clock is None or pins.get("C") != clock:
                source = _net_name(module, pins.get("C"))
                offenders.append(f"{where}: {kind} clocked by {source}, not {CLOCK}")
    return tuple(offenders)


def _rejected(top: str, netlist: Path, work: Path, offenders: tuple[str, ...]) -> EquivResult:
    (work / "structural.txt").write_text("\n".join(offenders) + "\n", encoding="utf-8")
    return EquivResult(top, netlist, 0, 0, (), 0.0, work / "structural.txt", structural=offenders)


def _parse(status: str) -> tuple[int, int, tuple[str, ...]]:
    found, of = _FOUND.search(status), _OF.search(status)
    if found is None or of is None:
        raise ToolchainError("unexpected equiv_status output")
    unproven = tuple(sorted({m.group(1) for m in _UNPROVEN.finditer(status)}))
    cells, proven = int(found.group(1)), int(of.group(1))
    if cells - proven != len(_UNPROVEN_LINE.findall(status)):
        raise ToolchainError("equiv_status lists a different number of unproven cells than it counts")
    return cells, proven, unproven


_PROOF = [
    "design -copy-from gold -as gold gold",
    "design -copy-from gate -as gate gate",
    "equiv_make gold gate equiv",
    "hierarchy -top equiv",
    "async2sync",
]


def _proof(seq: int) -> list[str]:
    """``equiv_simple -seq 0`` proves the combinational pairs only; every register pair is left to
    ``equiv_induct``, whose hypothesis then holds all of them. A pair proven by ``equiv_simple`` drops out of
    that hypothesis, and synthesis may merge two equivalent RTL registers into one flip-flop (the tile's
    ``pending_q`` and its memory's ``rvalid_q`` are one flip-flop in the netlist): only the two register
    pairs, both in the hypothesis, tie the two gold registers together."""
    return [
        *_PROOF,
        "equiv_simple -seq 0",
        f"equiv_induct -seq {seq}",
        "tee -o status.txt equiv_status",
        "equiv_status -assert",
    ]


def _cut_leaves(top: str, leaves: Sequence[str], side: str) -> list[str]:
    """Flatten everything but the kept leaves, then cut every leaf instance out (``expose -evert``).

    Its output pins become top-level inputs, shared by gold and gate since they carry the same names; its
    input pins become top-level outputs, which the proof must show equal. Identical leaf netlists that
    receive equal inputs produce equal outputs, so treating the leaf outputs as free inputs is sound, and it
    keeps two copies of an adder out of every SAT problem. The port list is saved so that ``_run`` can check
    that both sides cut the same pins (an uncut or unpaired pin would go unchecked)."""
    if not leaves:
        return ["flatten"]
    return [
        *(f"setattr -mod -set keep_hierarchy 1 {module}" for module in leaves),
        "flatten",
        "expose -evert " + " ".join(f"t:{module}" for module in leaves),
        f"hierarchy -top {top}",
        f"tee -q -o ports_{side}.txt select -list x:*",
    ]


def _ports(listing: Path) -> set[str]:
    return {line.split("/", 1)[1] for line in listing.read_text(encoding="utf-8").split() if "/" in line}


def _run(
    toolchain: Toolchain, script: str, top: str, netlist: Path, work: Path, *, cut: bool = False
) -> EquivResult:
    status_file = work / "status.txt"
    listings = (work / "ports_gold.txt", work / "ports_gate.txt")
    status_file.unlink(missing_ok=True)  # the caller removed stale listings before its first run (``_fresh``)
    start = time.perf_counter()
    try:
        toolchain.run_yosys(script, work, log_name="equiv.log")
    except ToolchainError:
        if not status_file.exists():  # failed before the proof (elaboration / netlist error): not a verdict
            raise
    seconds = time.perf_counter() - start
    if cut and _ports(listings[0]) != _ports(listings[1]):
        differ = sorted(_ports(listings[0]) ^ _ports(listings[1]))
        raise ToolchainError(f"gold and gate cut different leaf pins: {differ[:10]}")
    cells, proven, unproven = _parse(status_file.read_text(encoding="utf-8", errors="replace"))
    return EquivResult(top, netlist, cells, proven, unproven, seconds, work / "equiv.log")


def _key(
    top: RtlTop, gate: Path, kept: tuple[str, ...], seq: int, toolchain: Toolchain, *, recipe: str = RECIPE
) -> str:
    """Digest of everything a verdict depends on: recipe, tool, RTL, parameters and the netlist."""
    digest = hashlib.sha256()
    for part in (
        recipe,
        str(seq),
        str(toolchain.yosys),
        top.name,
        repr(sorted(top.parameters.items())),
        *kept,
    ):
        digest.update(part.encode() + b"\0")
    for path in (*top.paths(), gate):
        digest.update(path.name.encode() + b"\0" + path.read_bytes())
    return digest.hexdigest()


def _gold(top: RtlTop, net: GateNetlist, work: Path, out: Path) -> str:
    """The script elaborating the gold side into ``out``: the RTL, with the kept leaves' netlists, cut."""
    params = " ".join(f"-chparam {k} {v}" for k, v in sorted(top.parameters.items()))
    defines = " ".join(f"-D{d}" for d in top.defines)
    leaf_files = {ARITHMETIC_LEAVES[m] for m in net.kept}
    rtl = [p for p, f in zip(top.paths(), top.files, strict=True) if f not in leaf_files]
    read = []
    if net.kept:
        assert net.hierarchical is not None
        doc = json.loads(net.hierarchical.read_text(encoding="utf-8"))
        doc["modules"] = {m: v for m, v in doc["modules"].items() if m in net.kept}
        leaves = work / "leaves.json"
        leaves.write_text(json.dumps(doc), encoding="utf-8")
        read.append(f'read_json "{leaves.as_posix()}"')
    files = " ".join(f'"{p.as_posix()}"' for p in rtl)
    return "\n".join(
        [
            *read,
            f"read_verilog -sv -noautowire {defines} {files}",
            f"hierarchy -check -top {top.name} {params}",
            "proc",
            *_cut_leaves(top.name, net.kept, "gold"),
            "memory",
            "opt_clean",
            f'write_json "{out.as_posix()}"',
        ]
    )


def _widths(netlist: Path, top: str) -> dict[str, int]:
    nets = json.loads(netlist.read_text(encoding="utf-8"))["modules"][top]["netnames"]
    return {name: len(n["bits"]) for name, n in nets.items() if not n.get("hide_name")}


def _wire(name: str) -> str:
    """A selection pattern for exactly this wire (``[`` ``]`` would open a character class; ``?`` matches)."""
    return "w:" + "".join("?" if ch in "[]*?" else ch for ch in name)


def _split_narrowed(gold: Path, gate: Path, top: str) -> list[str]:
    """``equiv_make`` pairs same-named wires of equal width only, and skips the rest silently. Synthesis
    narrows some wires (``wreduce`` drops constant top bits, e.g. a constant byte of a snapshot register), so
    those are split into single-bit wires on both sides: their bits then pair one by one."""
    g, n = _widths(gold, top), _widths(gate, top)
    narrowed = sorted(name for name in g.keys() & n.keys() if g[name] != n[name])
    return [f"splitnets {' '.join(_wire(name) for name in narrowed)}"] if narrowed else []


def _fresh(work: Path) -> None:
    for name in ("status.txt", "ports_gold.txt", "ports_gate.txt"):
        (work / name).unlink(missing_ok=True)


def check(top: RtlTop, net: GateNetlist, work: Path, *, seq: int = 1) -> EquivResult:
    """Prove ``net`` (from ``synthesized``) equivalent to ``top``'s RTL - compositionally if arithmetic leaves
    were kept; never raises on a mismatch. The verdict is cached in ``work`` under a digest of the RTL, the
    netlist, the recipe and the tool (verify_all removes ``build/`` first, so each from-scratch run proves
    everything once)."""
    toolchain = Toolchain.discover()
    work.mkdir(parents=True, exist_ok=True)
    gate = net.hierarchical or net.netlist
    offenders = structural_offenders(gate)
    if offenders:
        return _rejected(top.name, net.netlist, work, offenders)
    key = _key(top, gate, net.kept, seq, toolchain)
    cached = _cached(work, key, top.name, net.netlist, net.kept)
    if cached is not None:
        return cached
    _fresh(work)
    gold = work / "gold.json"
    toolchain.run_yosys(_gold(top, net, work, gold), work, log_name="gold.log")
    split = _split_narrowed(gold, gate, top.name)
    (work / "split.txt").write_text("\n".join(split) + "\n", encoding="utf-8")
    script = [
        f'read_json "{gold.as_posix()}"',
        f"hierarchy -top {top.name}",
        *split,
        "rename -top gold",
        "design -stash gold",
        f'read_json "{gate.as_posix()}"',
        f"hierarchy -top {top.name}",
        *_cut_leaves(top.name, net.kept, "gate"),
        *split,
        "rename -top gate",
        "design -stash gate",
        *_proof(seq),
    ]
    run = _run(toolchain, "\n".join(script), top.name, net.netlist, work, cut=bool(net.kept))
    return _store(work, key, dataclasses.replace(run, shared_leaves=net.kept))


def _cached(
    work: Path, key: str, top: str, netlist: Path, shared: tuple[str, ...] = ()
) -> EquivResult | None:
    verdict = work / "verdict.json"
    if not verdict.exists():
        return None
    doc = json.loads(verdict.read_text(encoding="utf-8"))
    if doc.get("key") != key:
        return None
    unproven = tuple(doc["unproven"])
    return EquivResult(
        top, netlist, doc["cells"], doc["proven"], unproven, doc["seconds"], work / "equiv.log", shared
    )


def _store(work: Path, key: str, result: EquivResult) -> EquivResult:
    verdict = {
        "key": key,
        "cells": result.equiv_cells,
        "proven": result.proven,
        "unproven": list(result.unproven),
        "seconds": result.seconds,
    }
    (work / "verdict.json").write_text(json.dumps(verdict), encoding="utf-8")
    return result


def check_leaf(leaf: str, net: GateNetlist, work: Path, *, seq: int = 1) -> EquivResult:
    """The other half of the compositional proof: a kept leaf's netlist, exactly as synthesized inside
    ``net``, against the leaf's RTL (the leaves keep their operator outputs as named nets, so each pair's cone
    is one adder, shifter or comparator). Cached like ``check``."""
    if net.hierarchical is None or leaf not in net.kept:
        raise ValueError(f"{leaf} was not kept as a separate module")
    toolchain = Toolchain.discover()
    work.mkdir(parents=True, exist_ok=True)
    doc = json.loads(net.hierarchical.read_text(encoding="utf-8"))
    doc["modules"] = {leaf: doc["modules"][leaf]}
    gate = work / "leaf.json"
    gate.write_text(json.dumps(doc), encoding="utf-8")
    offenders = structural_offenders(gate)
    if offenders:
        return _rejected(leaf, gate, work, offenders)
    rtl = RtlTop(leaf, (ARITHMETIC_LEAVES[leaf],))
    key = _key(rtl, gate, (), seq, toolchain, recipe=LEAF_RECIPE)
    cached = _cached(work, key, leaf, gate)
    if cached is not None:
        return cached
    _fresh(work)
    files = " ".join(f'"{p.as_posix()}"' for p in rtl.paths())
    script = [
        f"read_verilog -sv -noautowire {files}",
        f"hierarchy -check -top {leaf}",
        "proc",
        "flatten",
        "memory",
        "opt_clean",
        "rename -top gold",
        "design -stash gold",
        f'read_json "{gate.as_posix()}"',
        f"hierarchy -top {leaf}",
        "rename -top gate",
        "design -stash gate",
        *_proof(seq),
    ]
    return _store(work, key, _run(toolchain, "\n".join(script), leaf, gate, work))


def check_netlists(
    top: str,
    gold: Path,
    gate: Path,
    work: Path,
    *,
    leaves: Sequence[str] = (),
    seq: int = 1,
    structural: bool = True,
) -> EquivResult:
    """The same flow with a netlist as gold: ``gate`` (e.g. a netlist edited after sign-off) against ``gold``.

    ``gold`` is the signed-off netlist, itself proven equivalent to the RTL by ``check``, so by transitivity
    a pair that differs here differs from the RTL. Both are hierarchical netlists whose ``leaves`` are cut
    out as in ``check`` (an edit inside a leaf is ``check_leaf``'s to catch). The gates' enumerated names
    (``_N_``, from synthesis) are hidden on both sides, so the pairs are the ports and the RTL-named nets.
    Cached like ``check``, under a digest of both netlists. ``structural=False`` runs the SAT proof alone
    (only to show what it cannot see)."""
    toolchain = Toolchain.discover()
    work.mkdir(parents=True, exist_ok=True)
    offenders = structural_offenders(gate) if structural else ()
    if offenders:
        return _rejected(top, gate, work, offenders)
    digest = hashlib.sha256()
    for part in (RECIPE, "netlists", str(seq), str(toolchain.yosys), top, *leaves):
        digest.update(part.encode() + b"\0")
    for path in (gold, gate):
        digest.update(path.read_bytes() + b"\0")
    key = digest.hexdigest()
    cached = _cached(work, key, top, gate)
    if cached is not None:
        return cached
    _fresh(work)
    script = []
    for side, netlist in (("gold", gold), ("gate", gate)):
        script += [
            f'read_json "{netlist.as_posix()}"',
            f"hierarchy -top {top}",
            "rename -hide w:_*_ c:_*_",
            *_cut_leaves(top, leaves, side),
            f"rename -top {side}",
            f"design -stash {side}",
        ]
    run = _run(toolchain, "\n".join([*script, *_proof(seq)]), top, gate, work, cut=bool(leaves))
    return _store(work, key, run)


# ---------------------------------------------------------------------------------------------- co-simulation


@dataclass(frozen=True)
class CosimResult:
    top: str
    cycles: int
    outputs: tuple[str, ...]
    first_mismatch: int | None  # cycle index, or None if every output agreed in every cycle

    @property
    def agrees(self) -> bool:
        return self.first_mismatch is None


def random_row(rng: random.Random, inputs: Sequence[str], widths: dict[str, int], cycle: int) -> list[int]:
    """Resets low in the first two cycles, then rarely; every other input uniformly random."""
    row = []
    for name in inputs:
        if name in ("rst_n", "aon_rst_n"):
            row.append(0 if cycle < 2 or (name == "rst_n" and rng.random() < 0.002) else 1)
        elif widths[name] == 1:
            row.append(int(rng.random() < 0.5))
        else:
            row.append(rng.getrandbits(widths[name]))
    return row


def cosimulate(
    top: RtlTop, net: GateNetlist, work: Path, *, cycles: int = 2_000, seed: int = 1
) -> CosimResult:
    """The flat netlist (``tools/gatesim``) against the RTL (CXXRTL) from reset on the same random
    stimulus, every output compared after every clock edge. ``equiv_induct`` proves that the two cannot
    diverge once they agree on every paired net; this checks that they start out agreeing (and agree on a
    long random run)."""
    from hwgov.power import gatesim  # noqa: PLC0415 - simulators only for this check
    from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model  # noqa: PLC0415

    exported = gatesim.export_netlist(json.loads(net.netlist.read_text(encoding="utf-8")), top.name)
    work.mkdir(parents=True, exist_ok=True)
    gates = work / "netlist.gates"
    gates.write_text(exported.text, encoding="ascii")
    rng = random.Random(seed)  # noqa: S311 - test stimulus, not cryptography
    widths = dict(exported.widths)
    rows = [random_row(rng, exported.inputs, widths, c) for c in range(cycles)]
    _, names, trace = gatesim.run(gates, exported.inputs, rows, work, vcd=False)
    library = build_cxxrtl_model(top.name, top.paths(), parameters=top.parameters or None)
    with CxxrtlSimulator(library) as sim:
        for c, row in enumerate(rows):
            for port, value in zip(exported.inputs, row, strict=True):
                sim.poke(port, value)
            sim.tick()
            if tuple(sim.peek(n) for n in names) != trace[c][: len(names)]:
                return CosimResult(top.name, cycles, names, c)
    return CosimResult(top.name, cycles, names, None)


# ---------------------------------------------------------------------------------------------- mutation


def cells_driving(module: dict[str, object], bits: set[int]) -> list[str]:
    cells = module["cells"]
    assert isinstance(cells, dict)
    out = []
    for name, cell in cells.items():
        for port, pbits in cell["connections"].items():
            if cell["port_directions"][port] == "output" and bits & {b for b in pbits if isinstance(b, int)}:
                out.append(name)
    return out


def mutate_netlist(
    netlist: Path, out: Path, edit: Callable[[dict[str, object]], str], *, module: str | None = None
) -> tuple[Path, str]:
    """Copy a JSON netlist with ``edit`` applied to one module (``module``, or the only module of a flat
    netlist); ``edit`` returns a description."""
    doc = json.loads(netlist.read_text(encoding="utf-8"))
    if module is None:
        (target,) = doc["modules"].values()
    else:
        target = doc["modules"][module]
    description = edit(target)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc), encoding="utf-8")
    return out, description


def net_bits(module: dict[str, object], name: str) -> list[int]:
    nets = module["netnames"]
    assert isinstance(nets, dict)
    return [b for b in nets[name]["bits"] if isinstance(b, int)]


def driver_of(module: dict[str, object], name: str, bit: int = 0) -> str:
    """The cell driving bit ``bit`` of net ``name``."""
    (cell,) = cells_driving(module, {net_bits(module, name)[bit]})
    return cell
