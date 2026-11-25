"""AI Technique Whitelist verifier (MIRI26 Art. II.20, IV.2(b), IV.5).

Inspectors must verify that the training code of a run above the Monitored Threshold uses only whitelisted
techniques. This verifier combines a static analysis of the submitted Python training code (``ast``) with the
run's declared technique configuration:

* every import must be an allowed module (exact match — a whole package is not implicitly allowed);
* every name reached through an import is resolved through the import aliases (and simple re-bindings such
  as ``t = torch``) to a dotted name, which must match the CTB list's ``allowed_names`` patterns: anything not
  explicitly allowed fails (``torch.load``, ``torch.hub.load``, ``torch.utils.cpp_extension.load_inline``,
  ``numpy.load``, ...). Prohibited names (dynamic code execution, process spawning, raw network access,
  deserialisation, native-extension loading) fail with a dedicated message even if a pattern would allow them;
* constructs that defeat static resolution fail: ``getattr`` / ``setattr`` / ``delattr`` with a computed
  name, dunder attribute access other than ``__init__`` (``().__class__.__base__.__subclasses__()``), a module
  object used as a value (passed, returned or stored), ``__import__``, ``exec`` and friends, star imports;
* calls the CTB list maps to a technique are recorded; every declared technique must be on the whitelist and
  not prohibited, and every technique detected in the code must have been declared.

This is a *heuristic* first gate, fail-closed by construction but not a proof: static analysis cannot show
what a program does at run time (Gate 3 audit finding 10). It is backed by supervised data access, checkpoints
on request and declared-workload reruns (MIRI26 IV.2, VII.1).
"""

from __future__ import annotations

import ast
import fnmatch
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from hwgov.sim.toolchain import repo_root

WHITELIST_PATH = Path("specs") / "technique_whitelist.json"


REFLECTIVE = frozenset({"getattr", "setattr", "delattr"})
UNVERIFIABLE_NAMES = frozenset(
    {"__import__", "exec", "eval", "compile", "__builtins__", "globals", "vars", "locals", "breakpoint"}
)


@dataclass(frozen=True)
class Whitelist:
    techniques: Mapping[str, frozenset[str]]
    prohibited: frozenset[str]
    allowed_modules: frozenset[str]
    allowed_names: tuple[str, ...]
    call_techniques: Mapping[str, str]
    prohibited_calls: tuple[str, ...]

    def allows(self, technique: str) -> bool:
        category, _, name = technique.partition(":")
        return technique not in self.prohibited and name in self.techniques.get(category, frozenset())

    def name_allowed(self, dotted: str) -> bool:
        return any(fnmatch.fnmatchcase(dotted, pattern) for pattern in self.allowed_names)

    def name_prohibited(self, dotted: str) -> bool:
        return any(fnmatch.fnmatchcase(dotted, pattern) for pattern in self.prohibited_calls)


@cache
def load_whitelist(path: Path | None = None) -> Whitelist:
    raw = json.loads((path or (repo_root() / WHITELIST_PATH)).read_text(encoding="utf-8"))
    return Whitelist(
        {k: frozenset(v) for k, v in raw["techniques"].items()},
        frozenset(raw["prohibited_techniques"]),
        frozenset(raw["allowed_modules"]),
        tuple(raw["allowed_names"]),
        dict(raw["call_techniques"]),
        tuple(raw["prohibited_calls"]),
    )


def _is_dunder(name: str) -> bool:
    return name.startswith("__") and name.endswith("__") and name != "__init__"


@dataclass
class WhitelistReport:
    violations: list[tuple[int, str]] = field(default_factory=list)
    techniques_in_code: set[str] = field(default_factory=set)

    @property
    def passed(self) -> bool:
        return not self.violations


class _Analyzer(ast.NodeVisitor):
    def __init__(self, wl: Whitelist, report: WhitelistReport) -> None:
        self.wl = wl
        self.report = report
        self.aliases: dict[str, str] = {}  # local name -> dotted name of what was imported (or re-bound)

    def _bad(self, node: ast.AST, message: str) -> None:
        self.report.violations.append((getattr(node, "lineno", 0), message))

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name not in self.wl.allowed_modules:
                self._bad(node, f"import of non-whitelisted module {alias.name}")
            if alias.asname:
                self.aliases[alias.asname] = alias.name
            else:
                self.aliases[alias.name.split(".")[0]] = alias.name.split(".")[0]

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        if node.level:
            self._bad(node, "relative imports cannot be verified against the whitelist")
        elif module not in self.wl.allowed_modules:
            self._bad(node, f"import from non-whitelisted module {module}")
        for alias in node.names:
            if alias.name == "*":
                self._bad(node, "star imports defeat static verification")
                continue
            self.aliases[alias.asname or alias.name] = f"{module}.{alias.name}"

    def _resolve(self, node: ast.expr) -> tuple[str, bool] | None:
        """Dotted name of an attribute chain, and whether its root is an imported (or re-bound) name."""
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        imported = node.id in self.aliases
        head = self.aliases.get(node.id, node.id)
        return ".".join([head, *reversed(parts)]), imported

    def _reference(self, node: ast.AST, name: str, *, imported: bool) -> None:
        """Any reference (call or not) to a name: prohibited names fail, names reached through an import must
        be allowlisted, technique-bearing names are recorded."""
        if self.wl.name_prohibited(name):
            self._bad(node, f"prohibited call {name}")
        elif imported and not self.wl.name_allowed(name):
            self._bad(node, f"reference to non-allowlisted name {name}")
        technique = self.wl.call_techniques.get(name)
        if technique is not None:
            self.report.techniques_in_code.add(technique)

    def visit_Assign(self, node: ast.Assign) -> None:
        # ``t = torch`` / ``opt_cls = torch.optim``: follow simple re-bindings of imported names, so the
        # re-bound name is checked like the original (the right-hand side is checked as a reference too).
        resolved = self._resolve(node.value) if isinstance(node.value, ast.Name | ast.Attribute) else None
        self.generic_visit(node)
        if resolved is not None and resolved[1]:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.aliases[target.id] = resolved[0]

    def visit_Attribute(self, node: ast.Attribute) -> None:
        chain: ast.expr = node
        while isinstance(chain, ast.Attribute):
            if _is_dunder(chain.attr):
                self._bad(node, f"dunder attribute {chain.attr} defeats static verification")
                return
            chain = chain.value
        resolved = self._resolve(node)
        if resolved is None:
            self.generic_visit(node)
            return
        if resolved[1] and isinstance(node.ctx, ast.Store | ast.Del):
            self._bad(node, f"assignment to {resolved[0]} rewrites an imported module")
            return
        self._reference(node, resolved[0], imported=resolved[1])

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Name) and node.func.id in REFLECTIVE:
            resolved = self._resolve(node.args[0]) if node.args else None
            attr = node.args[1] if len(node.args) >= 2 else None
            if resolved is None or not (isinstance(attr, ast.Constant) and isinstance(attr.value, str)):
                self._bad(
                    node, f"{node.func.id} with a computed target or attribute defeats static verification"
                )
            elif _is_dunder(attr.value):
                self._bad(node, f"{node.func.id} of dunder {attr.value} defeats static verification")
            elif node.func.id != "getattr" and resolved[1]:
                self._bad(node, f"{node.func.id} on {resolved[0]} rewrites an imported module")
            else:
                self._reference(node, f"{resolved[0]}.{attr.value}", imported=resolved[1])
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id in UNVERIFIABLE_NAMES:
            self._bad(node, f"reference to {node.id} defeats static verification")
        elif node.id in self.aliases:
            # A bare imported name used as a value: an allowlisted class or function is fine, a module object
            # (``f(torch)``) is not — its attributes could no longer be resolved statically.
            self._reference(node, self.aliases[node.id], imported=True)


def verify_training_code(
    source: str, declared: Mapping[str, str], whitelist: Whitelist | None = None
) -> WhitelistReport:
    """``declared`` maps technique category -> technique name from the run's IV.2(a) report."""
    wl = whitelist or load_whitelist()
    report = WhitelistReport()
    for category, name in sorted(declared.items()):
        technique = f"{category}:{name}"
        if not wl.allows(technique):
            report.violations.append((0, f"declared technique {technique} is not on the whitelist"))
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        report.violations.append((exc.lineno or 0, f"training code does not parse: {exc.msg}"))
        return report
    _Analyzer(wl, report).visit(tree)
    declared_set = {f"{c}:{n}" for c, n in declared.items()}
    for technique in sorted(report.techniques_in_code - declared_set):
        report.violations.append((0, f"code uses undeclared technique {technique}"))
    for technique in sorted(report.techniques_in_code):
        if not wl.allows(technique):
            report.violations.append((0, f"code uses non-whitelisted technique {technique}"))
    return report
