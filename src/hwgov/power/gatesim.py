"""Bridge to ``tools/gatesim`` (Rust): fast two-state simulation of the synthesized gate-level netlists.

CXXRTL simulates the fine-grained generic-gate netlists correctly but slowly (about 230 cycles/s for the
17.6k-cell ``act_tile`` netlist: word-level feedback between bits of one wire forces delta cycles; splitting
nets only doubles it), far too slow for a calibration set of ~10^5 cycles. ``gatesim`` levelizes the same
netlist once and evaluates it in topological order. It is checked against both references: net-for-net
against the CXXRTL model of the netlist (identical per-bit SAIF activity on every net) and output-for-output
against the CXXRTL model of the RTL on every cycle (tests/ext_f_power/test_gate_level.py).

``export_netlist`` turns Yosys JSON into the ``hwgov-gates 1`` line format documented in
``tools/gatesim/src/lib.rs``; ``run`` simulates one stimulus (one row of input values per cycle) and returns
the VCD path and the per-cycle output values; ``saif`` converts a VCD with the Rust converter.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from hwgov.power.saif import Activity, read_saif
from hwgov.sim.toolchain import ToolchainError, repo_root

_GATES = {"$_NOT_": "NOT", "$_NAND_": "NAND", "$_NOR_": "NOR"}


def crate_dir() -> Path:
    return repo_root() / "tools" / "gatesim"


def binary() -> Path:
    """Build (``cargo build --release --offline``, a no-op when current) and return the simulator."""
    cargo = shutil.which("cargo")
    if cargo is None:
        raise ToolchainError("cargo not found (needed for tools/gatesim)")
    crate = crate_dir()
    proc = subprocess.run(  # noqa: S603 - fixed toolchain executable and arguments
        [cargo, "build", "--release", "--offline", "--quiet", "--manifest-path", str(crate / "Cargo.toml")],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "CARGO_TARGET_DIR": str(crate / "target")},
    )
    exe = crate / "target" / "release" / ("gatesim.exe" if sys.platform == "win32" else "gatesim")
    if proc.returncode != 0 or not exe.is_file():
        raise ToolchainError(f"building tools/gatesim failed:\n{proc.stderr[-4000:]}")
    return exe


@dataclass(frozen=True)
class ExportedNetlist:
    text: str
    inputs: tuple[str, ...]  # input ports except the clock, in netlist order
    outputs: tuple[str, ...]
    widths: Mapping[str, int]


def export_netlist(  # noqa: PLR0912, PLR0915 - one pass over ports, cells and nets, case by case
    netlist: Mapping[str, object], top: str, clock: str = "clk"
) -> ExportedNetlist:
    """Yosys JSON (a flat module of generic gates and fine-grained flip-flops) -> ``hwgov-gates 1``."""
    modules = netlist["modules"]
    assert isinstance(modules, dict)
    module = modules[top]
    dense: dict[int | str, int] = {}

    def bit(b: int | str) -> int:
        if isinstance(b, str) and b not in ("0", "1"):
            raise ValueError(f"undefined constant bit {b!r} in {top}")
        if b not in dense:
            dense[b] = len(dense)
        return dense[b]

    body: list[str] = []
    ports = module["ports"]
    inputs: list[str] = []
    outputs: list[str] = []
    widths: dict[str, int] = {}
    clock_bit: int | None = None
    for name, port in ports.items():
        ids = [bit(b) for b in port["bits"]]
        widths[name] = len(ids)
        kind = "input" if port["direction"] == "input" else "output"
        if port["direction"] not in ("input", "output"):
            raise ValueError(f"inout port {name} is not supported")
        body.append(f"{kind} {name} {len(ids)} {' '.join(map(str, ids))}")
        if kind == "input":
            if name == clock:
                if len(ids) != 1:
                    raise ValueError("the clock must be one bit")
                clock_bit = ids[0]
            else:
                inputs.append(name)
        else:
            outputs.append(name)
    if clock_bit is None:
        raise ValueError(f"no clock input {clock!r}")
    for name, cell in module["cells"].items():
        ctype = str(cell["type"])
        conn = cell["connections"]
        if ctype in _GATES:
            pins = [bit(conn["Y"][0]), bit(conn["A"][0])]
            if ctype != "$_NOT_":
                pins.append(bit(conn["B"][0]))
            body.append(f"gate {_GATES[ctype]} {' '.join(map(str, pins))}")
        elif ctype.startswith("$_DFF"):
            kind = ctype[2:-1]  # "$_DFFE_PN0P_" -> "DFFE_PN0P"
            if bit(conn["C"][0]) != clock_bit:
                raise ValueError(f"flip-flop {name} is not clocked by {clock}")
            reset = str(bit(conn["R"][0])) if "R" in conn else "-"
            enable = str(bit(conn["E"][0])) if "E" in conn else "-"
            body.append(f"ff {kind} {bit(conn['Q'][0])} {bit(conn['D'][0])} {clock_bit} {reset} {enable}")
        else:
            raise ValueError(f"cell {name}: unsupported type {ctype}")
    for name, net in module["netnames"].items():
        if net.get("hide_name"):
            continue
        # An undriven name (a SystemVerilog function's argument or local, after synthesis): nothing to trace.
        if any(isinstance(b, str) and b not in ("0", "1") for b in net["bits"]):
            continue
        ids = [bit(b) for b in net["bits"]]
        body.append(f"net {name} {len(ids)} {' '.join(map(str, ids))}")
    consts = [f"const {dense[c]} {c}" for c in ("0", "1") if c in dense]
    head = [f"hwgov-gates 1 {top}", f"bits {len(dense)}", *consts, f"clock {clock_bit}"]
    return ExportedNetlist("\n".join(head + body) + "\n", tuple(inputs), tuple(outputs), widths)


def write_stimulus(path: Path, inputs: Sequence[str], rows: Sequence[Sequence[int]]) -> None:
    lines = ["inputs " + " ".join(inputs)]
    lines += [" ".join(format(v, "x") for v in row) for row in rows]
    path.write_text("\n".join(lines) + "\n", encoding="ascii")


def read_trace(path: Path) -> tuple[tuple[str, ...], list[tuple[int, ...]]]:
    lines = path.read_text(encoding="ascii").splitlines()
    header = lines[0].split()
    if header[0] != "outputs":
        raise ToolchainError("malformed gatesim trace")
    return tuple(header[1:]), [tuple(int(v, 16) for v in line.split()) for line in lines[1:]]


def run(
    netlist_path: Path,
    inputs: Sequence[str],
    rows: Sequence[Sequence[int]],
    work: Path,
    *,
    vcd: bool = True,
    samples: tuple[int, int] | None = None,
) -> tuple[Path | None, tuple[str, ...], list[tuple[int, ...]]]:
    """Simulate ``rows`` (one row of input values per cycle, in ``inputs`` order). The VCD holds the pre-edge
    samples of cycles ``samples = (first, last)`` (inclusive; default every cycle); the returned values are
    the post-edge outputs of every cycle."""
    work.mkdir(parents=True, exist_ok=True)
    stimulus, trace = work / "stimulus.txt", work / "trace.txt"
    vcd_path = work / "window.vcd" if vcd else None
    write_stimulus(stimulus, inputs, rows)
    args = [str(binary()), "run", str(netlist_path), str(stimulus), str(vcd_path or "-"), str(trace)]
    if samples is not None:
        args += [str(samples[0]), str(samples[1])]
    proc = subprocess.run(args, capture_output=True, text=True, check=False)  # noqa: S603 - our own binary
    if proc.returncode != 0:
        raise ToolchainError(f"gatesim run failed: {proc.stderr[-2000:]}")
    names, values = read_trace(trace)
    return vcd_path, names, values


def saif(vcd_path: Path, design: str, saif_path: Path, end: int | None = None) -> Activity:
    """Per-bit SAIF activity of a VCD, computed by the Rust converter (same format as ``write_saif``)."""
    args = [str(binary()), "saif", str(vcd_path), design, str(saif_path)]
    if end is not None:
        args.append(str(end))
    proc = subprocess.run(args, capture_output=True, text=True, check=False)  # noqa: S603 - our own binary
    if proc.returncode != 0:
        raise ToolchainError(f"gatesim saif failed: {proc.stderr[-2000:]}")
    return read_saif(saif_path.read_text(encoding="ascii"))
