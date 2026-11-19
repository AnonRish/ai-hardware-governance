"""Yosys synthesis and structural checks for every RTL top.

Two profiles:

* ``generic`` — technology-independent ``synth`` (ASIC-oriented clean-RTL check).
* ``xilinx``  — ``synth_xilinx -family xc7`` (Artix-7/Kintex-7 class FPGA resource estimate).

Each run fails on: any ``Warning:`` line in the Yosys log, ``check -assert`` findings (multiple
drivers, undriven nets, combinational loops), and any inferred latch (before and after mapping).
These are synthesis-level checks only: no place-and-route, no timing closure, no bitstream.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from hwgov.eda.manifest import RtlTop
from hwgov.sim.toolchain import Toolchain, ToolchainError, repo_root

Profile = Literal["generic", "xilinx"]

_STAT_CELL = re.compile(r"^\s+(\d+)\s+(?:[\d.]+\s+)?(\$?[\w$]+)\s*$")


@dataclass
class SynthReport:
    top: str
    defines: tuple[str, ...]
    profile: Profile
    ok: bool
    warnings: list[str] = field(default_factory=list)
    cells: dict[str, int] = field(default_factory=dict)
    error: str = ""
    log_path: str = ""

    @property
    def clean(self) -> bool:
        return self.ok and not self.warnings


def _workdir(top: RtlTop, profile: Profile) -> Path:
    tag = hashlib.sha256(("|".join(top.defines) + profile).encode()).hexdigest()[:8]
    return repo_root() / "build" / "synth" / f"{top.name}-{profile}-{tag}"


def synth_script(top: RtlTop, profile: Profile) -> str:
    files = " ".join(f'"{p.as_posix()}"' for p in top.paths())
    defines = " ".join(f"-D{d}" for d in top.defines)
    chparams = " ".join(f"-chparam {k} {v}" for k, v in sorted(top.parameters.items()))
    flow = (
        f"synth -top {top.name} -flatten"
        if profile == "generic"
        else f"synth_xilinx -top {top.name} -family xc7 -flatten"
    )
    return "\n".join(
        [
            f"read_verilog -sv -noautowire {defines} {files}",
            f"hierarchy -check -top {top.name} {chparams}",
            "proc",
            "select -assert-none t:$dlatch t:$adlatch t:$dlatchsr",
            "check -assert",
            flow,
            "check -assert",
            "select -assert-none t:$_DLATCH*_ t:$_DLATCHSR*_ t:LDCE t:LDPE",
            "tee -q -o stat.txt stat",
        ]
    )


def yosys_synth(top: RtlTop, profile: Profile = "generic") -> SynthReport:
    """Synthesize ``top`` with the requested profile and return a structured report."""
    work = _workdir(top, profile)
    report = SynthReport(top.name, top.defines, profile, ok=False, log_path=str(work / "synth.log"))
    try:
        log = Toolchain.discover().run_yosys(synth_script(top, profile), work, log_name="synth.log")
    except ToolchainError as exc:
        report.error = str(exc)
        return report
    report.ok = True
    report.warnings = [line.strip() for line in log.splitlines() if line.startswith("Warning:")]
    stat_file = work / "stat.txt"
    if stat_file.exists():
        for line in stat_file.read_text(encoding="utf-8", errors="replace").splitlines():
            match = _STAT_CELL.match(line)
            if match:
                report.cells[match.group(2)] = report.cells.get(match.group(2), 0) + int(match.group(1))
    return report
