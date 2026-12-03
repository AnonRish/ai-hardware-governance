"""Extension E: machine-checked assume-guarantee contracts of the governance boundary (ARCHITECTURE.md §17).

* :mod:`hwgov.contracts.registry`   — the contract registry ``specs/gov_contracts.json`` (blocks, assumptions,
  guarantees, system theorems and the evidence for each)
* :mod:`hwgov.contracts.lean`       — builds ``formal/contracts`` (Lean 4) and audits the axioms of every root
  theorem
* :mod:`hwgov.contracts.smt`        — bit-precise SMT-LIB2 checks of the same machines, run through z3
* :mod:`hwgov.contracts.isolation`  — structural isolation of the untrusted host in ``gov_compose_top``
"""
