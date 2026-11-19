"""Render OpenSCAD drafts with warnings promoted to errors, then validate the STL independently."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from hwgov.cad.stl_check import StlReport, check_stl
from hwgov.sim.toolchain import ToolchainError, repo_root

SCAD_MODELS = ("flexheg_enclosure", "pod_faraday_rack", "bandwidth_switch")
DRAFT_TAG = "DRAFT_REQUIRES_EE_ME_AND_SECURITY_LAB_REVIEW"
# Intended number of separate rigid bodies per draft (an extra shell means a floating, unsupported part):
# enclosure = base + lid; rack = shell + door + 2 vent panels + I/O plate; switch = base + lever.
EXPECTED_SHELLS = {"flexheg_enclosure": 2, "pod_faraday_rack": 5, "bandwidth_switch": 2}


@dataclass
class RenderResult:
    model: str
    returncode: int
    warnings: list[str]
    log: str
    stl: StlReport | None


def _openscad() -> str:
    exe = shutil.which("openscad")
    if exe is None:
        raise ToolchainError("openscad not found on PATH")
    return exe


def render(model: str, timeout_s: int = 1800) -> RenderResult:
    """Render ``cad/openscad/<model>.scad`` to STL with ``--hardwarnings`` and check the mesh."""
    root = repo_root()
    source = root / "cad" / "openscad" / f"{model}.scad"
    if DRAFT_TAG not in source.read_text(encoding="utf-8"):
        raise ToolchainError(f"{source.name} lacks the {DRAFT_TAG} status tag")
    out_dir = root / "build" / "cad"
    out_dir.mkdir(parents=True, exist_ok=True)
    stl = out_dir / f"{model}.stl"
    stl.unlink(missing_ok=True)
    proc = subprocess.run(  # noqa: S603 - fixed tool, repository paths
        [_openscad(), "--hardwarnings", "-o", str(stl), str(source)],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_s,
    )
    log = proc.stdout + proc.stderr
    warnings = [line for line in log.splitlines() if "WARNING" in line.upper() or "ERROR" in line.upper()]
    report = check_stl(stl) if stl.exists() and proc.returncode == 0 else None
    if report is not None and report.shells != EXPECTED_SHELLS[model]:
        report.problems.append(f"{report.shells} shells, expected {EXPECTED_SHELLS[model]} (floating part?)")
    return RenderResult(model, proc.returncode, warnings, log, report)


def main() -> None:
    for model in SCAD_MODELS:
        result = render(model)
        stl = result.stl
        detail = (
            f"tri={stl.triangles} shells={stl.shells} vol={stl.volume_mm3:.0f}mm3 problems={stl.problems}"
            if stl
            else "no STL"
        )
        print(f"{model}: rc={result.returncode} warnings={len(result.warnings)} {detail}")  # noqa: T201
        for warning in result.warnings[:5]:
            print(f"    {warning}")  # noqa: T201


if __name__ == "__main__":
    main()


__all__ = ["DRAFT_TAG", "EXPECTED_SHELLS", "SCAD_MODELS", "Path", "RenderResult", "render"]
