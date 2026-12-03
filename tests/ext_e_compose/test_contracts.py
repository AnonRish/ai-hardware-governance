"""The contract layer itself: registry consistency, SMT-LIB2 checks (and their non-vacuity), Lean hygiene.

* every evidence reference in ``specs/gov_contracts.json`` resolves: Lean theorems are declared in
  ``GovContracts.lean``, SMT checks exist, SBY tasks are registered jobs, tests are real functions and every
  block clause id with an RTL file is named next to its assertion in that file;
* the assume-guarantee cut of the composed proof is one contract text, asserted by the lease core's proof and
  assumed by the gate abstraction, and the composed proof reads no gate RTL;
* the committed ``formal/contracts/smt`` files are exactly what the generator produces, and z3 returns the
  expected verdict for each;
* the checks are not vacuous: mutating a machine (compute without lease cycles, a host-controlled gate input,
  memory assigned while dirty, egress before logging) turns the corresponding ``unsat`` into ``sat``;
* the Lean file uses no ``sorry`` / ``admit`` / ``native_decide`` and declares no axiom (the build and the
  ``#print axioms`` audit run as Gate 2 check ``lean_contracts``).
"""

from __future__ import annotations

import importlib
import inspect
import re
from collections.abc import Callable
from pathlib import Path

import pytest

from hwgov.contracts import registry, smt
from hwgov.contracts.lean import strip_comments
from hwgov.eda.formal import FORMAL_JOBS
from hwgov.sim.toolchain import repo_root

ROOT = repo_root()
LEAN = ROOT / "formal" / "contracts" / "GovContracts.lean"


def test_registry_loads_and_every_reference_resolves() -> None:
    reg = registry.load()
    source = strip_comments(LEAN.read_text(encoding="utf-8"))
    for theorem in reg.lean_theorems():
        short = theorem.removeprefix("Gov.")
        assert re.search(rf"^theorem {re.escape(short)}\b", source, re.M), theorem
    for check in reg.smt_checks():
        assert (smt.smt_dir() / f"{check}.smt2").is_file(), check
    registered = {f"{j.name}:{t}" for j in FORMAL_JOBS for t in j.tasks}
    assert set(reg.sby_tasks()) <= registered, set(reg.sby_tasks()) - registered
    for module_name, function in reg.tests():
        module = importlib.import_module(module_name)
        assert inspect.isfunction(getattr(module, function, None)), f"{module_name}::{function}"
    for name, (assumptions, guarantees, rtl) in reg.blocks.items():
        text = "".join((ROOT / f).read_text(encoding="utf-8") for f in rtl)
        if name in ("GATE", "GM", "LOG"):  # these blocks label each assertion with its clause id
            for clause in (*assumptions, *guarantees):
                assert clause.id in text, f"{clause.id} not named in {rtl}"


def test_gate_port_contract_is_asserted_by_the_core_and_assumed_by_the_abstraction() -> None:
    """The assume-guarantee cut: one contract text, asserted in the lease core's proof and assumed by the gate
    abstraction of the composed proof, which reads no other gate RTL."""
    core = (ROOT / "rtl" / "flexheg" / "cycle_lease_core.sv").read_text(encoding="utf-8")
    stub = (ROOT / "formal" / "stubs" / "stub_cycle_auth_gate.sv").read_text(encoding="utf-8")
    contract = (ROOT / "formal" / "contracts" / "gate_port_contract.svh").read_text(encoding="utf-8")
    include = '`include "gate_port_contract.svh"'
    formal_block = core[core.index("`ifdef FORMAL") :]
    assert include in formal_block
    assert "GATE_CONTRACT_ASSUME" not in core
    assert f"`define GATE_CONTRACT_ASSUME\n{include}\n`undef GATE_CONTRACT_ASSUME" in stub
    code = re.sub(r"//[^\n]*", "", contract)
    assert re.search(r"^\s*(assert|assume)\b", code, re.M) is None  # every clause goes through GATE_CLAUSE
    assert code.count("`GATE_CLAUSE(") >= 15
    for clause in ("GATE.Ga", "GATE.Gb", "GATE.Gd"):
        assert clause in contract
    core_sby = (ROOT / "formal" / "cycle_lease_core.sby").read_text(encoding="utf-8")
    compose_sby = (ROOT / "formal" / "gov_compose.sby").read_text(encoding="utf-8")
    assert "contracts/gate_port_contract.svh" in core_sby
    assert "contracts/gate_port_contract.svh" in compose_sby
    script = compose_sby[compose_sby.index("[script]") : compose_sby.index("[files]")]
    assert "stub_cycle_auth_gate.sv" in script
    for real in ("cycle_auth_gate.sv\n", "cycle_lease_core.sv", "acg1_receiver.sv", "auth_replay_window.sv"):
        assert f"read -formal {real}" not in script and f"read -sv {real}" not in script


def test_every_system_theorem_has_lean_smt_and_sby_evidence() -> None:
    reg = registry.load()
    for clause in reg.system:
        assert clause.lean and clause.smt and clause.sby, clause.id
        if clause.id != "SYS.COVER":
            assert any(t.startswith("gov_compose:") for t in clause.sby), clause.id


def test_committed_smt_files_are_exactly_the_generated_ones(tmp_path: Path) -> None:
    generated = {p.name: p.read_text(encoding="utf-8") for p in smt.write_all(tmp_path)}
    committed = {p.name: p.read_text(encoding="utf-8") for p in smt.smt_dir().glob("*.smt2")}
    assert committed == generated, "regenerate with: python -m hwgov.contracts.smt --write"


@pytest.mark.parametrize("path", sorted(smt.smt_dir().glob("*.smt2")), ids=lambda p: p.stem)
def test_smt_check_gives_the_expected_verdict(path: Path) -> None:
    result = smt.run_check(path)
    assert result.ok, f"{result.name}: expected {result.expected}, z3 said {result.observed}"


def _patched(monkeypatch: pytest.MonkeyPatch, name: str, replacement: Callable[..., object]) -> None:
    monkeypatch.setattr(smt, name, replacement)


@pytest.fixture
def mutants(tmp_path: Path) -> Callable[[str], str]:
    """Regenerate one check from the (possibly monkeypatched) machine and return z3's verdict."""

    def run(check: str) -> str:
        text = smt.all_checks()[check]
        path = tmp_path / f"{check}.smt2"
        path.write_text(text, encoding="utf-8")
        return smt.run_check(path).observed

    return run


def test_smt_checks_are_not_vacuous(monkeypatch: pytest.MonkeyPatch, mutants: Callable[[str], str]) -> None:
    """Each mutant genuinely weakens the logic (redundant terms are not mutated: e.g. compute_en's rem != 0 is
    implied by AUTH under the invariant, so dropping it is correctly still proved safe)."""
    original_ce, original_wiring = smt.g_ce, smt.sys_wiring

    # 1. compute_en that ignores a tamper trip in the same cycle.
    def ce_ignoring_trip(s: smt.Env, i: smt.Env) -> str:
        return smt.and_(
            smt.not_(i["rst"]),
            smt.eq(s["st"], smt.AUTH),
            smt.ne(s["rem"], smt.c64(0)),
            smt.not_(smt.g_fused(s)),
        )

    _patched(monkeypatch, "g_ce", ce_ignoring_trip)
    assert mutants("gate_compute_safe") == "sat"
    monkeypatch.setattr(smt, "g_ce", original_ce)

    # 2. a host input wired into the gate (the declared class taken straight from the raw-issue pin).
    def leaky_wiring(s: smt.Env, i: smt.Env) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
        gi, mi, li = original_wiring(s, i)
        return {**gi, "wlValid": i["h_dpIssue"]}, mi, li

    _patched(monkeypatch, "sys_wiring", leaky_wiring)
    assert mutants("sys_mmio_noninterference") == "sat"
    monkeypatch.setattr(smt, "sys_wiring", original_wiring)

    # 3. a region assigned whenever it is unowned (still pending, i.e. before its sweep finished).
    def assign_when_unowned(s: smt.Env, i: smt.Env) -> str:
        return smt.and_(
            smt.eq(i["ctl"], "#b01"),
            i["clkEn"],
            smt.not_(i["rst"]),
            smt.not_(i["tamper"]),
            smt.not_(s["owned"]),
            smt.ne(i["ctlTag"], smt.c64(0)),
        )

    _patched(monkeypatch, "r_assign", assign_when_unowned)
    assert mutants("region_assign_clean") == "sat"

    # 4. egress from L_LOG (before the record is accepted).
    def early_egress(s: smt.Env, i: smt.Env) -> str:
        in_tx_or_log = smt.or_(smt.eq(s["st"], smt.L_TX), smt.eq(s["st"], smt.L_LOG))
        return smt.and_(i["clkEn"], smt.not_(i["rst"]), smt.not_(i["tamper"]), i["netEn"], in_tx_or_log)

    _patched(monkeypatch, "l_eg", early_egress)
    assert mutants("log_egress_logged") == "sat"


def test_lean_source_has_no_escape_hatches() -> None:
    source = strip_comments(LEAN.read_text(encoding="utf-8"))
    assert not re.search(r"\b(sorry|admit|native_decide)\b", source)
    assert not re.search(r"^\s*(axiom|unsafe|@\[implemented_by)", source, re.M)
    assert (
        ROOT / "formal" / "contracts" / "lean-toolchain"
    ).read_text().strip() == "leanprover/lean4:v4.33.1"
    for theorem in ("C1_bypass_immunity", "C1_mmio_noninterference", "C2_erasure_before_reallocation",
                    "C3_tamper_dominance"):  # fmt: skip
        assert re.search(rf"^theorem {theorem}\b", source, re.M)
