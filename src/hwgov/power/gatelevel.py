"""Gate-level netlists of RTL tops (ARCHITECTURE.md §18).

``synthesize`` maps a top to Yosys' generic two-input CMOS gates (``synth -flatten; abc -g cmos2``: NAND, NOR,
NOT and the fine-grained flip-flops) and writes the JSON netlist; RTL names survive (no ``-purge``) and every
other net gets a public name (``rename -enumerate``). No PDK exists on this host (``[UNAVAILABLE_IN_ENV]``),
so these generic cells are the technology ``specs/power_model.json`` describes. The netlist is simulated by
``tools/gatesim`` (``hwgov.power.gatesim``).

``build_cxxrtl`` reads that very JSON netlist back into Yosys and compiles a CXXRTL model of it with the
CXXRTL VCD API, the independent reference ``gatesim`` is checked against net by net (CXXRTL does not simulate
the fine-grained cells, so for this model only each gate becomes coarse cells joined by *private* wires and
each flip-flop the equivalent one-bit coarse flip-flop under the same name; every wire of the netlist is
marked ``keep`` first, because ``opt_clean`` treats enumerated ``_N_`` names as internal and would delete one
that only aliases another net; CXXRTL's debug information covers public wires only, so its VCD carries
exactly the netlist's nets). ``GateLevelSimulator`` drives that model and records a VCD of every net.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from hwgov.sim.cxxrtl import CxxrtlSimulator, _cxxrtl_include_dir
from hwgov.sim.toolchain import Toolchain, ToolchainError, compile_shared_library, repo_root

_SYNTH_RECIPE = (
    "gate-synth-2: read_verilog -sv; hierarchy; synth -flatten; abc -g cmos2; opt_clean; "
    "rename -enumerate; stat -tech cmos; write_json"
)
_KEEP_RECIPE = (
    "keep-5: keep_hierarchy set on the kept modules for synth; rename -enumerate on the top only; "
    "keep_hierarchy unset before write_json netlist.json; delete $scopeinfo; flatten -noscopeinfo; "
    "write_json flat.json; kept="
)
_CXXRTL_RECIPE = (
    "gate-cxxrtl-2: read_json; keep every netlist wire; techmap gates+flops to coarse cells; opt_clean; "
    "write_cxxrtl; vcd"
)

_EXPORTS = [
    "cxxrtl_design_create",
    "cxxrtl_create",
    "cxxrtl_destroy",
    "cxxrtl_eval",
    "cxxrtl_commit",
    "cxxrtl_step",
    "cxxrtl_get_parts",
    "cxxrtl_vcd_create",
    "cxxrtl_vcd_destroy",
    "cxxrtl_vcd_timescale",
    "cxxrtl_vcd_add_from_without_memories",
    "cxxrtl_vcd_sample",
    "cxxrtl_vcd_read",
]

_GATE_MAP = """\
(* techmap_celltype = "$_NAND_" *)
module _hwgov_nand (input A, input B, output Y);
  assign Y = ~(A & B);
endmodule
(* techmap_celltype = "$_NOR_" *)
module _hwgov_nor (input A, input B, output Y);
  assign Y = ~(A | B);
endmodule
(* techmap_celltype = "$_NOT_" *)
module _hwgov_not (input A, output Y);
  assign Y = ~A;
endmodule
(* techmap_celltype = "$_DFF_P_" *)
module _hwgov_dff_p (input C, input D, output Q);
  \\$dff #(.WIDTH(1), .CLK_POLARITY(1'b1)) _TECHMAP_REPLACE_ (.CLK(C), .D(D), .Q(Q));
endmodule
(* techmap_celltype = "$_DFFE_PP_" *)
module _hwgov_dffe_pp (input C, input E, input D, output Q);
  \\$dffe #(.WIDTH(1), .CLK_POLARITY(1'b1), .EN_POLARITY(1'b1)) _TECHMAP_REPLACE_ (
      .CLK(C), .EN(E), .D(D), .Q(Q));
endmodule
(* techmap_celltype = "$_DFFE_PN_" *)
module _hwgov_dffe_pn (input C, input E, input D, output Q);
  \\$dffe #(.WIDTH(1), .CLK_POLARITY(1'b1), .EN_POLARITY(1'b0)) _TECHMAP_REPLACE_ (
      .CLK(C), .EN(E), .D(D), .Q(Q));
endmodule
(* techmap_celltype = "$_DFF_PN0_ $_DFF_PN1_" *)
module _hwgov_adff (input C, input R, input D, output Q);
  parameter _TECHMAP_CELLTYPE_ = "";
  localparam [0:0] V = (_TECHMAP_CELLTYPE_ == "$_DFF_PN1_");
  \\$adff #(.WIDTH(1), .CLK_POLARITY(1'b1), .ARST_POLARITY(1'b0), .ARST_VALUE(V)) _TECHMAP_REPLACE_ (
      .CLK(C), .ARST(R), .D(D), .Q(Q));
endmodule
(* techmap_celltype = "$_DFFE_PN0P_ $_DFFE_PN0N_ $_DFFE_PN1P_ $_DFFE_PN1N_" *)
module _hwgov_adffe (input C, input R, input E, input D, output Q);
  parameter _TECHMAP_CELLTYPE_ = "";
  localparam [0:0] V  = (_TECHMAP_CELLTYPE_ == "$_DFFE_PN1P_") || (_TECHMAP_CELLTYPE_ == "$_DFFE_PN1N_");
  localparam [0:0] EP = (_TECHMAP_CELLTYPE_ == "$_DFFE_PN0P_") || (_TECHMAP_CELLTYPE_ == "$_DFFE_PN1P_");
  \\$adffe #(.WIDTH(1), .CLK_POLARITY(1'b1), .EN_POLARITY(EP), .ARST_POLARITY(1'b0), .ARST_VALUE(V))
      _TECHMAP_REPLACE_ (.CLK(C), .ARST(R), .EN(E), .D(D), .Q(Q));
endmodule
"""


@dataclass(frozen=True)
class GateNetlist:
    """A synthesized top: its JSON netlist and Yosys' cell statistics."""

    top: str
    netlist: Path  # flat (one module of generic gates and flip-flops)
    cells: Mapping[str, int]  # cell type -> count (Yosys internal gate names, e.g. ``$_NAND_``)
    transistors: int  # Yosys' CMOS transistor estimate (``stat -tech cmos``)
    hierarchical: Path | None = None  # with ``keep_hierarchy``: the netlist before flattening
    kept: tuple[str, ...] = ()  # the modules synthesized as separate modules

    def load(self) -> dict[str, object]:
        loaded = json.loads(self.netlist.read_text(encoding="utf-8"))
        assert isinstance(loaded, dict)
        return loaded

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.netlist.read_bytes()).hexdigest()


def _param_literal(value: int | str) -> str:
    return str(value) if isinstance(value, int) else value


def synthesize(
    top: str,
    sources: Sequence[Path],
    parameters: Mapping[str, int | str] | None = None,
    build_root: Path | None = None,
    keep_hierarchy: Sequence[str] = (),
) -> GateNetlist:
    """Synthesize ``top`` to generic CMOS gates; cached on every input.

    ``keep_hierarchy`` names modules to synthesize as separate modules (no optimization across their
    boundary): that netlist is kept as ``hierarchical`` (for compositional equivalence checking) and
    ``netlist`` is the same design flattened afterwards (``flatten`` copies cells, it does not
    re-optimize)."""
    params = dict(sorted((parameters or {}).items()))
    keep = tuple(sorted(set(keep_hierarchy)))
    toolchain = Toolchain.discover()
    digest = hashlib.sha256()
    digest.update(top.encode())
    for name, value in params.items():
        digest.update(f"{name}={_param_literal(value)};".encode())
    for src in sources:
        digest.update(src.name.encode())
        digest.update(src.read_bytes())
    digest.update(_SYNTH_RECIPE.encode())
    if keep:
        digest.update((_KEEP_RECIPE + ",".join(keep)).encode())
    digest.update(str(toolchain.yosys).encode())
    work = (build_root or repo_root() / "build" / "gatelevel") / f"{top}-{digest.hexdigest()[:16]}"
    netlist = work / ("flat.json" if keep else "netlist.json")
    hierarchical = work / "netlist.json" if keep else None
    stat_file = work / "stat.txt"
    if not (netlist.exists() and stat_file.exists()):
        work.mkdir(parents=True, exist_ok=True)
        files = " ".join(f'"{src.as_posix()}"' for src in sources)
        chparams = " ".join(f"-chparam {name} {_param_literal(value)}" for name, value in params.items())
        # flatten skips modules marked keep_hierarchy: unmark them first, so that both the flat netlist and a
        # later flatten of the hierarchical one (the equivalence check's) inline the kept modules.
        flatten = [
            *(f"setattr -mod -unset keep_hierarchy {module}" for module in keep),
            "write_json netlist.json",
            # The flat netlist is gates and flip-flops only: drop the $scopeinfo records (no logic) that
            # synth -flatten left for the inlined submodules, and create none for the leaves inlined now.
            "delete t:$scopeinfo",
            "flatten -noscopeinfo",
            f"hierarchy -top {top}",
        ]
        flatten = flatten if keep else []
        # A kept module's internal nets stay private: the equivalence check then pairs only its RTL-named nets
        # (the module's netlist is the same on both sides of that proof, so pairing its gates adds nothing).
        rename = f"rename -enumerate {top}" if keep else "rename -enumerate"
        script = "\n".join(
            [
                f"read_verilog -sv -noautowire {files}",
                f"hierarchy -check -top {top} {chparams}",
                *(f"setattr -mod -set keep_hierarchy 1 {module}" for module in keep),
                f"synth -flatten -top {top}",
                "abc -g cmos2",
                "opt_clean",
                rename,
                *flatten,
                "tee -o stat.txt stat -tech cmos",
                f"write_json {netlist.name}",
            ]
        )
        toolchain.run_yosys(script, work, log_name="synth.log")
    cells, transistors = _parse_stat(stat_file.read_text(encoding="utf-8", errors="replace"))
    return GateNetlist(top, netlist, cells, transistors, hierarchical, keep)


_STAT_CELL = re.compile(r"^\s+(\d+)\s+(\$_\w+_)\s*$")
_STAT_TRANSISTORS = re.compile(r"Estimated number of transistors:\s+(\d+)")


def _parse_stat(text: str) -> tuple[dict[str, int], int]:
    cells = {m.group(2): int(m.group(1)) for line in text.splitlines() if (m := _STAT_CELL.match(line))}
    found = _STAT_TRANSISTORS.search(text)
    if not cells or not found:
        raise ToolchainError("unexpected `stat -tech cmos` output")
    return cells, int(found.group(1))


def build_cxxrtl(netlist: GateNetlist) -> Path:
    """Compile a CXXRTL model (with the VCD API) of exactly this JSON netlist; cached."""
    toolchain = Toolchain.discover()
    key = hashlib.sha256(f"{netlist.digest};{_CXXRTL_RECIPE};{toolchain.yosys}".encode()).hexdigest()[:16]
    work = netlist.netlist.parent / f"cxxrtl-{key}"
    suffix = {"win32": ".dll", "darwin": ".dylib"}.get(sys.platform, ".so")
    library = work / f"{netlist.top}_gates{suffix}"
    if library.exists():
        return library
    work.mkdir(parents=True, exist_ok=True)
    (work / "gate_map.v").write_text(_GATE_MAP, encoding="ascii")
    script = "\n".join(
        [
            f'read_json "{netlist.netlist.as_posix()}"',
            f"hierarchy -top {netlist.top}",
            "setattr -set keep 1 w:*",
            "techmap -map gate_map.v",
            "opt_clean",
            "write_cxxrtl model.cc",
        ]
    )
    toolchain.run_yosys(script, work, log_name="cxxrtl.log")
    unit = work / "unit.cc"
    unit.write_text(
        '#include "model.cc"\n'
        "#include <cxxrtl/capi/cxxrtl_capi.cc>\n"
        "#include <cxxrtl/capi/cxxrtl_capi_vcd.cc>\n",
        encoding="ascii",
    )
    compile_shared_library([unit], [_cxxrtl_include_dir(toolchain), work], library, _EXPORTS)
    return library


class GateLevelSimulator(CxxrtlSimulator):
    """CXXRTL simulation of a gate-level netlist with a VCD recorder over every net."""

    def __init__(self, library: Path, clock: str = "clk") -> None:
        super().__init__(library, clock=clock)
        dll = self._dll
        dll.cxxrtl_vcd_create.restype = ctypes.c_void_p
        dll.cxxrtl_vcd_destroy.argtypes = [ctypes.c_void_p]
        dll.cxxrtl_vcd_timescale.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p]
        dll.cxxrtl_vcd_add_from_without_memories.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        dll.cxxrtl_vcd_sample.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
        dll.cxxrtl_vcd_read.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self._vcd: int | None = None

    def __enter__(self) -> GateLevelSimulator:
        return self

    def start_vcd(self, timescale_ns: int = 1) -> None:
        if self._vcd is not None:
            raise ToolchainError("VCD recording already started")
        vcd = self._dll.cxxrtl_vcd_create()
        if not vcd:
            raise ToolchainError("cxxrtl_vcd_create returned NULL")
        self._dll.cxxrtl_vcd_timescale(vcd, timescale_ns, b"ns")
        self._dll.cxxrtl_vcd_add_from_without_memories(vcd, self._handle)
        self._vcd = vcd

    def sample(self, time: int) -> None:
        if self._vcd is None:
            raise ToolchainError("VCD recording not started")
        self._dll.cxxrtl_vcd_sample(self._vcd, time)

    def take_vcd(self) -> bytes:
        """The VCD text recorded since the previous call (the recorder's buffer is drained)."""
        if self._vcd is None:
            raise ToolchainError("VCD recording not started")
        data = ctypes.c_void_p()
        size = ctypes.c_size_t(0)
        self._dll.cxxrtl_vcd_read(self._vcd, ctypes.byref(data), ctypes.byref(size))
        return ctypes.string_at(data.value, size.value) if size.value and data.value else b""

    def close(self) -> None:
        if getattr(self, "_vcd", None) is not None:
            self._dll.cxxrtl_vcd_destroy(self._vcd)
            self._vcd = None
        super().close()
