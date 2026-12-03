"""Generate the KiCad drafts and run ``kicad-cli`` ERC and netlist export on them."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from hwgov.cad.kicad_designs import DESIGNS
from hwgov.cad.kicad_sch import Schematic, write_project
from hwgov.sim.toolchain import ToolchainError, repo_root


@dataclass
class ErcResult:
    design: str
    returncode: int
    violations: list[dict[str, object]] = field(default_factory=list)
    netlist_ok: bool = False
    nets: int = 0
    connectivity_mismatches: list[str] = field(default_factory=list)
    log: str = ""


_TOKEN = re.compile(r'\(|\)|"(?:[^"\\]|\\.)*"|[^\s()"]+')


def _parse_sexpr(text: str) -> list[object]:
    """Minimal S-expression parser (lists, quoted strings, atoms)."""
    stack: list[list[object]] = [[]]
    for token in _TOKEN.findall(text):
        if token == "(":
            stack.append([])
        elif token == ")":
            done = stack.pop()
            stack[-1].append(done)
        else:
            stack[-1].append(token[1:-1].replace('\\"', '"') if token.startswith('"') else token)
    return stack[0]


def _find(node: list[object], head: str) -> list[list[object]]:
    return [x for x in node if isinstance(x, list) and x and x[0] == head]


def netlist_connectivity(text: str) -> dict[str, set[tuple[str, str]]]:
    """Map net name (without the sheet prefix) -> set of (reference, pin) from a KiCad netlist."""
    (export,) = _parse_sexpr(text)
    assert isinstance(export, list)
    (nets_block,) = _find(export, "nets")
    result: dict[str, set[tuple[str, str]]] = {}
    for net in _find(nets_block, "net"):
        name = str(_find(net, "name")[0][1]).lstrip("/")
        nodes = {(str(_find(n, "ref")[0][1]), str(_find(n, "pin")[0][1])) for n in _find(net, "node")}
        result[name] = nodes
    return result


def design_connectivity(design: Schematic) -> dict[str, set[tuple[str, str]]]:
    result: dict[str, set[tuple[str, str]]] = {}
    for comp in design.components:
        for pin, net in comp.nets.items():
            if net is not None:
                result.setdefault(net, set()).add((comp.ref, pin))
    return result


def _kicad_cli() -> str:
    exe = shutil.which("kicad-cli")
    if exe is None:
        raise ToolchainError("kicad-cli not found on PATH")
    return exe


def _env() -> dict[str, str]:
    """Point KiCad's config/documents directories at the build tree (the user profile may not exist)."""
    base = repo_root() / "build" / "kicad-home"
    base.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["KICAD_CONFIG_HOME"] = str(base / "config")
    env["KICAD_DOCUMENTS_HOME"] = str(base / "documents")
    return env


def generate(design: Schematic) -> Path:
    return write_project(design, repo_root() / "cad" / "kicad" / design.name)


def erc(design: Schematic) -> ErcResult:
    sch = generate(design)
    out_dir = repo_root() / "build" / "kicad"
    out_dir.mkdir(parents=True, exist_ok=True)
    report = out_dir / f"{design.name}_erc.json"
    report.unlink(missing_ok=True)
    proc = subprocess.run(  # noqa: S603 - fixed tool, repository paths
        [_kicad_cli(), "sch", "erc", "--format", "json", "--severity-all", "--exit-code-violations",
         "-o", str(report), str(sch)],
        capture_output=True, text=True, check=False, env=_env(),
    )
    result = ErcResult(design.name, proc.returncode, log=proc.stdout + proc.stderr)
    if report.exists():
        data = json.loads(report.read_text(encoding="utf-8"))
        for sheet in data.get("sheets", []):
            result.violations.extend(sheet.get("violations", []))
    netlist = out_dir / f"{design.name}.net"
    net_proc = subprocess.run(  # noqa: S603 - fixed tool, repository paths
        [_kicad_cli(), "sch", "export", "netlist", "-o", str(netlist), str(sch)],
        capture_output=True, text=True, check=False, env=_env(),
    )
    if net_proc.returncode == 0 and netlist.exists():
        exported = netlist_connectivity(netlist.read_text(encoding="utf-8"))
        intended = design_connectivity(design)
        result.nets = len(exported)
        for name in sorted(set(exported) | set(intended)):
            if exported.get(name) != intended.get(name):
                result.connectivity_mismatches.append(
                    f"{name}: exported {sorted(exported.get(name, set()))} != intended {sorted(intended.get(name, set()))}"
                )
        result.netlist_ok = not result.connectivity_mismatches
        # The exported netlist embeds the absolute checkout path and an export timestamp. Refresh the
        # committed snapshot only when its *connectivity* changed, so verification runs never dirty the
        # working tree with path/date-only churn.
        committed = sch.with_suffix(".net")
        if (
            not committed.exists()
            or netlist_connectivity(committed.read_text(encoding="utf-8")) != exported
        ):
            shutil.copyfile(netlist, committed)
    return result


def main() -> None:
    for design in DESIGNS:
        result = erc(design)
        print(  # noqa: T201
            f"{design.name}: erc_rc={result.returncode} violations={len(result.violations)} "
            f"netlist={'ok' if result.netlist_ok else 'FAIL'} nets={result.nets}"
        )
        for violation in result.violations[:8]:
            print(f"    {violation.get('severity')}: {violation.get('type')}: {violation.get('description')}")  # noqa: T201
        for mismatch in result.connectivity_mismatches[:8]:
            print(f"    MISMATCH {mismatch}")  # noqa: T201
        if result.returncode not in (0, 5) or not result.netlist_ok:
            print(result.log[-1500:])  # noqa: T201


if __name__ == "__main__":
    main()
