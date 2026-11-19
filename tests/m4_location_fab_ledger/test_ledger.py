"""Compute ledger: reproduction of the Hardwired Pause thresholds, ledger percentages, headroom, census,
inference-only (phi) budgets, durability and recomputation accounting (HP §3.2.3, §5.5, §6.2-6.5).

Tolerances are stated per figure; HP prints two significant figures. One HP figure is NOT reproduced
exactly: the mid-2027 pause F_E "= 14M H100e" computes to 13.4M with the same chain (-4 %)."""

from __future__ import annotations

import math

import pytest

from hwgov import ledger as lg


def _pct(x: float) -> float:
    return 100 * x


def test_threshold_chain() -> None:
    assert round(lg.rho_frontier(), 1) == 6.3
    assert round(lg.research_overhead(lg.BETA_E)) == 11
    assert round(lg.research_overhead(lg.BETA_B)) == 12
    assert round(lg.U_F, 2) == 0.21
    assert round(lg.H100E_FLOP_PER_YEAR / 1e22, 1) == 3.1
    f_e, f_b = lg.evasion_threshold(), lg.breakout_threshold()
    assert round(f_e / 1e6, 1) == 6.4
    assert round(f_b / 1e7) * 10 == 180  # 175.5M -> "180M" (two significant figures)
    assert round(lg.ALPHA * f_e / 1e6, 1) == 1.6  # HP: "1.6M H100e"
    assert round(lg.ALPHA * f_b / 1e6) == 44  # HP: "44M H100e" (uses the unrounded F_B = 176M)
    assert round(lg.evasion_threshold(4.2e27) / 1e6, 1) == 13.4  # HP states 14M (not reproduced exactly)
    assert lg.research_overhead(10.0, delta=1.0) == pytest.approx(lg.rho_frontier())  # one leap: rho = rho_F


def test_ledger_percentages() -> None:
    f_e, f_b = lg.evasion_threshold(), lg.breakout_threshold()
    assert _pct(35e6 / f_b) == pytest.approx(20, abs=0.1)  # transitional U.S. breakout
    assert round(_pct(3.1e6 / f_b), 1) == 1.8  # transitional China
    assert round(_pct(0.001 * 35e6 / f_e), 2) == 0.55  # transitional U.S. evasion, pi_E = 0.001
    assert lg.dark_compute_high_cooperation(12e3) == pytest.approx(7.2e3)
    assert round(lg.dark_compute_high_cooperation(11.3e3) / 1e3, 1) == 6.8
    assert round(_pct(7.2e3 / f_e), 2) == 0.11
    assert (round(_pct(5 * 12e3 / f_e), 2), round(_pct(10 * 11.3e3 / f_e), 1)) == (0.94, 1.8)  # LC
    assert (round(_pct(5 * 12e3 / f_b), 3), round(_pct(10 * 11.3e3 / f_b), 3)) == (0.034, 0.064)
    assert (round(_pct(300e3 / f_e), 1), round(_pct(1e6 / f_e))) == (4.7, 16)  # NC
    assert (round(_pct(300e3 / f_b), 2), round(_pct(1e6 / f_b), 2)) == (0.17, 0.57)


def test_census_reproduces_us_missing_stock() -> None:
    us = [
        lg.HoldingType("publicly identifiable", 33e6, 0.0, 3.8e3),
        lg.HoldingType("on-books business/institutional", 2.1e6, 0.0019, 520),
        lg.HoldingType("off-books business/institutional", 35e3, 0.10, 160),
    ]
    assert round(lg.census_missing(us) / 1e3) == 12  # HP Table 5.1: 12k H100e


def test_inference_only_phi_budgets_and_headroom() -> None:
    f_b = lg.breakout_threshold()
    assert lg.inference_capacity_for_budget(1e6, 0.01) == pytest.approx(100e6)
    assert lg.inference_capacity_for_budget(1e6, 0.001) == pytest.approx(1e9)
    k_b = lg.inference_only_breakout(100 * 31e6, 1e-4)
    assert k_b == pytest.approx(310e3)
    assert round(_pct(k_b / f_b), 2) == 0.18
    assert 2.0 < lg.headroom_oom(lg.ALPHA * f_b, k_b) < 2.3  # "two orders of magnitude of headroom"
    assert lg.headroom_oom(lg.ALPHA * f_b, 35e6) < 0.15  # transitional U.S.: "almost no headroom"


def test_durability_and_erosion() -> None:
    assert 10 < lg.durability_years(2.0, 1.57) < 10.5  # 57 %/yr: two OOM ~ a decade
    assert lg.durability_years(2.0, 2.7) == pytest.approx(lg.durability_years(2.0, 1.57) * 0.454, rel=0.01)
    f0 = lg.evasion_threshold()
    assert lg.evasion_threshold(lg.frontier_budget(math.log(100) / math.log(1.57), 1.57)) == pytest.approx(
        f0 / 100
    )
    assert (
        round(lg.ALPHA * f0 / 100 / 1e3) == 16
        and round(lg.ALPHA * lg.breakout_threshold() / 100 / 1e3) == 439
    )


def test_state_ledger_certification_with_uncertainty() -> None:
    f_e, f_b = lg.evasion_threshold(), lg.breakout_threshold()
    us = lg.StateLedger(
        "U.S.",
        [
            lg.source("transitional inference", 35e6, pi_e=0.001, tau_e=1.0, pi_b=1.0, tau_b=1.0),
            lg.ComputeSource(
                "dark (HC)",
                lg.Interval(10e3, 14.4e3),
                lg.Interval.exact(0.5),
                lg.Interval.exact(1.0),
                lg.Interval.exact(1.0),
                lg.Interval.exact(1.0),
            ),
            lg.source("inference-only (phi=1e-4)", 3.1e9, pi_e=0.0, tau_e=0.0, pi_b=1e-4, tau_b=1.0),
            lg.source(
                "strategic reserve (sealed, powered off)", 100e3, pi_e=0.0, tau_e=0.0, pi_b=1.0, tau_b=1.0
            ),
        ],
    )
    assert us.l_e().high == pytest.approx(35e3 + 7.2e3)
    assert us.l_b().high == pytest.approx(35e6 + 14.4e3 + 310e3 + 100e3)
    # At the pause date both ledgers fit the 25 % allowances (L_B = 35.4M <= 43.9M) ...
    assert us.certify(f_e, f_b) == {"evasion": True, "breakout": True}
    binding = us.binding_sources(f_e, f_b)[0]
    assert binding[:2] == ("transitional inference", "B")  # ... the binding constraint HP identifies,
    assert binding[2] < 0.1  # with "almost no headroom": one year of 57 % efficiency gains breaks it
    one_year = lg.frontier_budget(1.0, 1.57)
    assert us.certify(lg.evasion_threshold(one_year), lg.breakout_threshold(one_year)) == {
        "evasion": True,
        "breakout": False,
    }
    with pytest.raises(ValueError, match="interval"):
        lg.Interval(2.0, 1.0)


def test_recomputation_accounting() -> None:
    honest = lg.RecomputeAccount(declared_model_flop=1e25, claimed_factor=1.5, executed_flop=1.5e25)
    assert not honest.flagged  # MIRI's example: 1e25 declared, 1.5e25 executed with recomputation
    hidden = lg.RecomputeAccount(1e25, 1.5, 1.8e25)
    assert hidden.flagged and hidden.unexplained_flop > 1e24
    inflated_claim = lg.RecomputeAccount(1e25, 3.0, 2.9e25)  # claiming 3x recomputation to hide work
    assert inflated_claim.flagged and inflated_claim.allowed_factor == lg.MAX_RECOMPUTE_FACTOR
