"""Build the Lean 4 contract specification and audit its axioms (ARCHITECTURE.md §17.4).

``lake build`` in ``formal/contracts`` checks every definition and proof of ``GovContracts.lean`` (the project
pins ``leanprover/lean4:v4.33.1`` and has no dependencies, so nothing is downloaded). A build that reports any
warning (``declaration uses 'sorry'`` is a warning in Lean) fails. Then ``#print axioms`` runs on every root
theorem listed in the contract registry: each may depend only on Lean's standard axioms ``propext``,
``Classical.choice`` and ``Quot.sound`` — not on ``sorryAx`` and not on ``Lean.ofReduceBool``
(``native_decide``).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from hwgov.sim.toolchain import ToolchainError, repo_root

STANDARD_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})
_DEPENDS = re.compile(r"'([\w.]+)' depends on axioms: \[([^\]]*)\]")
_NONE = re.compile(r"'([\w.]+)' does not depend on any axioms")


def contracts_dir() -> Path:
    return repo_root() / "formal" / "contracts"


def lake_executable() -> Path:
    explicit = os.environ.get("HWGOV_LAKE")
    if explicit:
        return Path(explicit)
    found = shutil.which("lake")
    if found:
        return Path(found)
    raise ToolchainError("lake (Lean 4) not found: install elan, or set HWGOV_LAKE")


@dataclass
class LeanResult:
    ok: bool
    seconds: float
    log: str
    axioms: dict[str, list[str]] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)


def strip_comments(source: str) -> str:
    """Remove Lean block (``/- ... -/``, doc comments included) and line (``--``) comments."""
    return re.sub(r"--[^\n]*", "", re.sub(r"/-.*?-/", "", source, flags=re.S))


def _run(args: list[str], cwd: Path, timeout_s: int) -> tuple[int, str]:
    proc = subprocess.run(  # noqa: S603 - fixed Lean toolchain executables
        args, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
        timeout=timeout_s,
    )  # fmt: skip
    return proc.returncode, proc.stdout + proc.stderr


def build_and_audit(theorems: list[str], timeout_s: int = 3600) -> LeanResult:
    """``lake build`` then ``#print axioms`` for ``theorems`` (fully qualified names)."""
    started = time.monotonic()
    lake = str(lake_executable())
    rc, log = _run([lake, "build"], contracts_dir(), timeout_s)
    problems = []
    if rc != 0:
        problems.append(f"lake build exited {rc}")
    if re.search(r"\bwarning\b", log):
        problems.append("lake build reported a warning (a `sorry` is reported as a warning)")
    source = strip_comments((contracts_dir() / "GovContracts.lean").read_text(encoding="utf-8"))
    if re.search(r"\b(sorry|admit|native_decide)\b", source) or re.search(r"^\s*axiom\s", source, re.M):
        problems.append("GovContracts.lean uses sorry / admit / native_decide or declares an axiom")
    axioms: dict[str, list[str]] = {}
    if rc == 0:
        check = repo_root() / "build" / "lean" / "AxiomCheck.lean"
        check.parent.mkdir(parents=True, exist_ok=True)
        check.write_text(
            "import GovContracts\n" + "".join(f"#print axioms {t}\n" for t in theorems), encoding="utf-8"
        )
        arc, alog = _run([lake, "env", "lean", str(check)], contracts_dir(), timeout_s)
        log += "\n--- #print axioms ---\n" + alog
        if arc != 0:
            problems.append(f"#print axioms exited {arc}")
        for name, listed in _DEPENDS.findall(alog):
            axioms[name] = [a.strip() for a in listed.split(",") if a.strip()]
        for name in _NONE.findall(alog):
            axioms[name] = []
        for theorem in theorems:
            if theorem not in axioms:
                problems.append(f"{theorem}: no axiom report (missing theorem?)")
            elif not set(axioms[theorem]) <= STANDARD_AXIOMS:
                extra = sorted(set(axioms[theorem]) - STANDARD_AXIOMS)
                problems.append(f"{theorem} depends on non-standard axioms {extra}")
    return LeanResult(not problems, time.monotonic() - started, log, axioms, problems)
