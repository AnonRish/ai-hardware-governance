"""Strict SystemVerilog lint with slang (pyslang): every warning group enabled, counts reported.

slang — a fully elaborating IEEE 1800-2017 compiler — is Gate 1's lint because it runs in-process on any
host. It runs with ``-Weverything`` and the gate treats any warning as a failure. Verilator and Icarus
Verilog, when installed, lint the same tops additionally from ``scripts/verify_all.sh`` (Lint+). The driver
runs in a child process so its C++-side diagnostic output is captured verbatim.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from dataclasses import dataclass

from hwgov.eda.manifest import RtlTop
from hwgov.sim.toolchain import repo_root

_SUMMARY_TAG = "HWGOV_LINT_SUMMARY "


@dataclass(frozen=True)
class LintReport:
    top: str
    defines: tuple[str, ...]
    errors: int
    warnings: int
    output: str

    @property
    def clean(self) -> bool:
        return self.errors == 0 and self.warnings == 0


def _param_args(top: RtlTop) -> list[str]:
    return [f"{name}={value}" for name, value in sorted(top.parameters.items())]


def _child_env() -> dict[str, str]:
    """The child imports hwgov from src/ (the package is used in place, not installed)."""
    paths = [str(repo_root() / "src"), os.environ.get("PYTHONPATH", "")]
    return {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in paths if p)}


def slang_lint(top: RtlTop) -> LintReport:
    """Lint one RTL top in a child interpreter and return the parsed result."""
    args = [sys.executable, "-m", "hwgov.eda.lint", "--top", top.name]
    for define in top.defines:
        args += ["--define", define]
    for param in _param_args(top):
        args += ["--param", param]
    args += [str(p) for p in top.paths()]
    proc = subprocess.run(  # noqa: S603 - runs this interpreter on our own module
        args, capture_output=True, text=True, check=False, cwd=repo_root(), env=_child_env()
    )
    output = proc.stdout + proc.stderr
    errors = warnings = -1
    for line in output.splitlines():
        if line.startswith(_SUMMARY_TAG):
            summary = json.loads(line[len(_SUMMARY_TAG) :])
            errors, warnings = int(summary["errors"]), int(summary["warnings"])
    if errors < 0:
        errors = 1  # the child crashed before summarising: count as an error, keep the output
    return LintReport(top.name, top.defines, errors, warnings, output)


def _run(top: str, files: list[str], defines: list[str], params: list[str]) -> int:
    from pyslang import driver  # noqa: PLC0415 - optional dependency, imported in the worker only

    drv = driver.Driver()
    drv.addStandardArgs()
    parts = ["slang", "--top", top, "-Weverything", "--error-limit=1000"]
    parts += [f"-D{d}" for d in defines]
    parts += [f"-G {p}" for p in params]
    parts += [f'"{f}"' for f in files]
    ok = drv.parseCommandLine(" ".join(parts), driver.CommandLineOptions())
    ok = ok and drv.processOptions()
    ok = ok and drv.parseAllSources()
    compilation = drv.createCompilation()
    drv.reportCompilation(compilation, False)
    drv.runAnalysis(compilation)
    drv.reportDiagnostics(False)
    engine = drv.diagEngine
    errors = int(engine.numErrors) + (0 if ok else 1)
    summary = {"errors": errors, "warnings": int(engine.numWarnings)}
    sys.stdout.flush()
    print(_SUMMARY_TAG + json.dumps(summary), flush=True)  # noqa: T201 - CLI output
    return 0 if errors == 0 else 1


def main() -> None:
    parser = argparse.ArgumentParser(description="slang -Weverything lint for one RTL top")
    parser.add_argument("--top", required=True)
    parser.add_argument("--define", action="append", default=[])
    parser.add_argument("--param", action="append", default=[])
    parser.add_argument("files", nargs="+")
    ns = parser.parse_args()
    raise SystemExit(_run(ns.top, ns.files, ns.define, ns.param))


if __name__ == "__main__":
    main()
