"""The contract registry ``specs/gov_contracts.json``: one machine-readable index of every block contract and
system theorem of the governance boundary and of the evidence that checks each (ARCHITECTURE.md §17.1)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from hwgov.sim.toolchain import repo_root

TestRef = tuple[str, str]


@dataclass(frozen=True)
class Clause:
    id: str
    text: str
    sby: tuple[str, ...] = ()
    lean: tuple[str, ...] = ()
    smt: tuple[str, ...] = ()
    tests: tuple[TestRef, ...] = ()
    discharged_by: str = ""


@dataclass(frozen=True)
class Registry:
    blocks: dict[
        str, tuple[tuple[Clause, ...], tuple[Clause, ...], tuple[str, ...]]
    ]  # assumptions, guarantees, rtl
    system: tuple[Clause, ...]

    def clauses(self) -> list[Clause]:
        out = [c for a, g, _ in self.blocks.values() for c in (*a, *g)]
        return out + list(self.system)

    def lean_theorems(self) -> list[str]:
        return sorted({t for c in self.clauses() for t in c.lean})

    def smt_checks(self) -> list[str]:
        return sorted({t for c in self.clauses() for t in c.smt})

    def sby_tasks(self) -> list[str]:
        return sorted({t for c in self.clauses() for t in c.sby})

    def tests(self) -> list[TestRef]:
        return sorted({t for c in self.clauses() for t in c.tests})


def _clause(raw: dict[str, object]) -> Clause:
    def strs(key: str) -> tuple[str, ...]:
        value = raw.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError(f"{raw.get('id')}: {key} must be a list of strings")
        return tuple(value)

    tests_raw = raw.get("tests", [])
    assert isinstance(tests_raw, list)
    tests = tuple((str(m), str(f)) for m, f in tests_raw)
    clause_id, text = raw.get("id"), raw.get("text")
    if not isinstance(clause_id, str) or not isinstance(text, str):
        raise ValueError(f"malformed clause {raw!r}")
    return Clause(
        clause_id, text, strs("sby"), strs("lean"), strs("smt"), tests, str(raw.get("discharged_by", ""))
    )


def load(path: Path | None = None) -> Registry:
    doc = json.loads((path or repo_root() / "specs" / "gov_contracts.json").read_text(encoding="utf-8"))
    if doc.get("schema") != "hwgov-gov-contracts" or doc.get("version") != 1:
        raise ValueError("not a version-1 contract registry")
    blocks = {}
    for name, block in doc["blocks"].items():
        blocks[name] = (
            tuple(_clause(c) for c in block["assumptions"]),
            tuple(_clause(c) for c in block["guarantees"]),
            tuple(block["rtl"]),
        )
    registry = Registry(blocks, tuple(_clause(c) for c in doc["system"]))
    ids = [c.id for c in registry.clauses()]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate clause id")
    known = set(ids)
    for assumptions, _, _ in blocks.values():
        for a in assumptions:
            if a.discharged_by not in ("environment", "co-simulation") and a.discharged_by not in known:
                raise ValueError(f"{a.id} is discharged by an unknown clause {a.discharged_by!r}")
    for clause in registry.system:
        uses = next(c for c in doc["system"] if c["id"] == clause.id)["uses"]
        missing = [u for u in uses if u not in known]
        if missing:
            raise ValueError(f"{clause.id} uses unknown clauses {missing}")
    return registry
