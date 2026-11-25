"""Adversarial #20 — algorithmic overhang and Cobb-Douglas sensitivity consistency (AIF; PAI Supplement D).

* The cap dial plus exploited error reproduces the published arithmetic (20 % + 6 % = 26 % vs ~75 % -> ~3x).
* Cobb-Douglas limiting cases: alpha = 0 -> 1x, alpha = 0.5 -> sqrt(3) = 1.73x, alpha = 1 -> 3x; 0.4..0.6 ->
  1.55x..1.93x.
* A final-run-only cap leaves algorithmic progress untouched: capabilities trail by exactly ln(k) and snap
  back the moment the cap is lifted (overhang). Reallocation slows the algorithmic level itself: no snap-back.
* Milestone delays grow toward, and stay below, the phantom-company lag ln(k) / ln(compute growth).
* An internal deployment lag weakens AI R&D feedback, slowing progress further.
The exact-integer 10^24 FLOP boundaries are covered in tests/ext_c_treaty/test_whitelist.py (Python) and the
firmware's u128 golden test (Rust).
"""

from __future__ import annotations

import itertools
from dataclasses import replace
from decimal import Decimal, localcontext
from fractions import Fraction

import pytest

from hwgov.vcad import pacing
from hwgov.vcad.params import load_params

TOL = Decimal("1e-40")


@pytest.fixture(scope="module")
def scenario() -> pacing.PacingScenario:
    return pacing.PacingScenario.from_params()


def test_cap_dial_plus_error_matches_the_published_arithmetic(scenario: pacing.PacingScenario) -> None:
    assert pacing.effective_capabilities_fraction(
        Fraction(3, 4), Fraction(1, 5), Fraction(6, 100)
    ) == Fraction(26, 100)
    assert scenario.cut == Fraction(75, 26) and 2 < scenario.cut < 3  # "an immediate ~3x cut"
    assert (
        pacing.compute_cut(Fraction(3, 4), Fraction(7, 10), Fraction(1, 10)) == 1
    )  # cap + error above baseline
    with pytest.raises(ValueError, match="out of range"):
        pacing.effective_capabilities_fraction(Fraction(3, 4), Fraction(0), Fraction(0))


def test_cobb_douglas_limiting_cases_and_sensitivity() -> None:
    three = Fraction(3)
    with localcontext() as ctx:
        ctx.prec = 50
        assert abs(pacing.cobb_douglas_slowdown(three, Decimal(0)) - 1) < TOL
        assert abs(pacing.cobb_douglas_slowdown(three, Decimal("0.5")) - Decimal(3).sqrt()) < TOL
        assert abs(pacing.cobb_douglas_slowdown(three, Decimal(1)) - 3) < TOL
    low, high = (pacing.cobb_douglas_slowdown(three, Decimal(a)) for a in ("0.4", "0.6"))
    assert Decimal("1.55") <= low < Decimal("1.56") and Decimal("1.93") <= high < Decimal("1.94")
    sweep = pacing.alpha_sweep(three, [Decimal(a) / 10 for a in range(11)])
    assert all(b[1] > a[1] for a, b in itertools.pairwise(sweep))  # monotonic in alpha
    with pytest.raises(ValueError, match="alpha"):
        pacing.cobb_douglas_slowdown(three, Decimal("1.1"))


def test_phantom_company_lag_bounds_the_milestone_delays(scenario: pacing.PacingScenario) -> None:
    lag = pacing.phantom_lag_years(scenario.cut, scenario.compute_growth)
    with localcontext() as ctx:
        ctx.prec = 50
        assert (
            abs(pacing.phantom_lag_years(Fraction(3), Decimal(5)) - Decimal(3).ln() / Decimal(5).ln()) < TOL
        )
    traj = pacing.simulate(scenario)
    span = traj.unpaced[-1] - traj.unpaced[0]
    delays = [traj.milestone_delay(traj.unpaced[0] + span * Decimal(f) / 10) for f in (1, 2, 3, 4, 5)]
    assert all(d is not None for d in delays)
    values = [d for d in delays if d is not None]
    assert all(b > a for a, b in itertools.pairwise(values))  # later milestones are delayed more
    assert values[-1] < lag and values[-1] > lag * Decimal("0.9")  # ... approaching the fixed phantom lag


def test_final_run_only_cap_builds_an_overhang_reallocation_does_not(scenario: pacing.PacingScenario) -> None:
    gaps = pacing.overhang_comparison(scenario, Decimal(3))
    with localcontext() as ctx:
        ctx.prec = 50
        ln_cut = Decimal(scenario.cut.numerator).ln() - Decimal(scenario.cut.denominator).ln()
    assert abs(gaps["final_run_only_gap_before_lift"] - ln_cut) < Decimal("1e-25")
    assert gaps["final_run_only_gap_after_lift"] == 0  # capabilities jump straight back to trend
    assert gaps["reallocation_gap_before_lift"] > gaps["final_run_only_gap_before_lift"]
    assert gaps["reallocation_gap_after_lift"] >= gaps["reallocation_gap_before_lift"]  # the delay persists


def test_alpha_zero_means_reallocation_cannot_slow_progress(scenario: pacing.PacingScenario) -> None:
    flat = pacing.simulate(replace(scenario, alpha=Decimal(0)))
    assert all(u == p for u, p in zip(flat.unpaced, flat.paced, strict=True))
    half = pacing.simulate(scenario).gap_at(Decimal(5))
    full = pacing.simulate(replace(scenario, alpha=Decimal(1))).gap_at(Decimal(5))
    assert 0 < half < full


def test_internal_deployment_lag_slows_the_ai_rnd_feedback_loop(scenario: pacing.PacingScenario) -> None:
    feedback = replace(scenario, feedback_beta=Decimal("0.05"))
    no_lag = pacing.simulate(feedback)
    lagged = pacing.simulate(replace(feedback, deployment_lag_years=Decimal("0.5")))
    assert lagged.unpaced[-1] < no_lag.unpaced[-1]
    assert lagged.paced[-1] < lagged.unpaced[-1]  # pacing and lags compound
    assert no_lag.unpaced[-1] > pacing.simulate(scenario).unpaced[-1]  # feedback accelerates progress


def test_conditional_safety_case_cap_engages_only_at_its_trigger(scenario: pacing.PacingScenario) -> None:
    unconditional = pacing.simulate(scenario)
    trigger = unconditional.unpaced[0] + (unconditional.unpaced[-1] - unconditional.unpaced[0]) / 4
    conditional = pacing.simulate(replace(scenario, trigger_level=trigger))
    fired = conditional.crossing(trigger, paced=False)
    assert fired is not None and fired > 0
    for t, u, p in zip(conditional.times, conditional.unpaced, conditional.paced, strict=True):
        if t < fired:
            assert u == p  # no slowdown before the safety-case trigger
    assert conditional.gap_at(Decimal(6)) > 0
    assert conditional.gap_at(Decimal(6)) < unconditional.gap_at(Decimal(6))  # later onset, smaller gap


def test_reference_trajectories_are_data_with_provenance_not_a_reimplementation() -> None:
    params = load_params()
    ref = params.reference_trajectories["modified_model"]
    assert isinstance(ref, dict) and ref["sar_delay_months"] == 4 and ref["ted_ai_delay_months"] == 5
    assert "reference data only" in str(params.reference_trajectories["source"])
    assert all(p.source for p in params.parameters.values())
