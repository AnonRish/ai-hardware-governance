"""Two-tier VCAD auditing (PAI Supplements A, B, D): the published error tables are reproduced exactly from
the per-attack estimates; error budgets follow the implemented measures; extra adversarial #21 (Supplement D
attack 8: training runs above the cap can hide internal inference) is flagged.
"""

from __future__ import annotations

from fractions import Fraction

import pytest

from hwgov.vcad.auditing import (
    SCENARIOS,
    BenchmarkReplay,
    LabelledJob,
    Severity,
    Tier,
    TrainingDataSource,
    aggregate_pnorm,
    aggregate_sum,
    aggregate_topk,
    attack8_residual,
    check_benchmarks,
    check_data_provenance,
    check_noncap_concentration,
    check_reclassification,
    check_training_run_size,
    error_budget,
    load_attack_model,
    merge,
    scenario_errors,
    whole_percent,
)

MODEL = load_attack_model()


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_published_aggregate_tables_reproduce_exactly(scenario: str) -> None:
    for tier in (Tier.BASELINE, Tier.ROBUST):
        errors = list(scenario_errors(MODEL, tier, scenario).values())
        published = MODEL.aggregates[tier.value]
        assert whole_percent(aggregate_pnorm(errors)) == published["pnorm2"][scenario]
        assert whole_percent(aggregate_topk(errors, 2)) == published["top2"][scenario]
        if tier == Tier.BASELINE:
            assert whole_percent(aggregate_sum(errors)) == published["sum"][scenario]
            assert whole_percent(aggregate_topk(errors, 1)) == published["top1"][scenario]


def test_error_budget_tracks_implemented_measures() -> None:
    assert whole_percent(error_budget(MODEL, "S2", []).pnorm2) == 55
    full = error_budget(MODEL, "S2", range(1, 18))
    assert whole_percent(full.pnorm2) == 6 and full.robust_attacks == {a.id for a in MODEL.attacks}
    without_whistleblowers = error_budget(MODEL, "S2", [m for m in range(1, 18) if m != 16])
    assert without_whistleblowers.robust_attacks == frozenset()  # measure 16 addresses every attack directly
    partial = error_budget(MODEL, "S2", [1, 2, 16, 17])  # classification measures only
    assert partial.robust_attacks == {"7"} and partial.per_attack["7"] == 5 and partial.per_attack["5a"] == 45
    with pytest.raises(ValueError, match="unknown measures"):
        error_budget(MODEL, "S1", [18])


def test_measure_matrix_matches_the_figure() -> None:
    direct = {m.id: m.direct for m in MODEL.measures}
    assert direct[3] == {"4", "5a", "5b", "6"} and direct[10] == {"2", "3"} and direct[16] == {"all"}
    assert {m.id for m in MODEL.measures_addressing("2")} == {9, 10, 16, 17}
    assert {m.id for m in MODEL.measures_addressing("7")} == {1, 2, 16, 17}


def test_attack8_training_run_cap_and_lag_designs() -> None:
    assert attack8_residual(Fraction(1, 10), MODEL) == (Fraction(2), Fraction(4))
    assert attack8_residual(Fraction(11, 100), MODEL) is None
    (finding,) = check_training_run_size(Fraction(15, 100), MODEL)
    assert finding.attacks == ("8",) and finding.severity == Severity.VIOLATION
    assert check_training_run_size(Fraction(1, 10), MODEL) == []
    assert set(MODEL.lag_design_attacks["UNIFORM_LAG"]) < set(
        MODEL.lag_design_attacks["INTERNAL_LAG_SAFETY_CARVEOUT"]
    )


def test_reclassification_concentration_benchmarks_and_provenance() -> None:
    jobs = [
        LabelledJob("j1", Fraction(90), False, True, "p1"),
        LabelledJob("j2", Fraction(10), False, False, "p2"),
    ]
    findings = check_reclassification(jobs)
    assert any(f.severity == Severity.VIOLATION for f in findings)
    assert check_noncap_concentration(jobs)  # one project holds 90 % of non-capabilities compute
    (replay,) = check_benchmarks([BenchmarkReplay("w", Fraction(100), Fraction(60))])
    assert replay.attacks == ("3",)
    assert check_benchmarks([BenchmarkReplay("w", Fraction(100), Fraction(95))]) == []
    sources = [
        TrainingDataSource("synthetic", True, False, False, False),
        TrainingDataSource("chats", False, False, True, False),
    ]
    assert {f.attacks for f in check_data_provenance(sources)} == {("5b",), ("6",)}
    report = merge(Tier.ROBUST, "S2", range(1, 18), findings, check_data_provenance(sources))
    assert not report.passed and {"5b", "6", "7"} <= report.attacks_flagged()
    assert whole_percent(report.budget().pnorm2) == 6
