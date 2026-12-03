"""Counter-only power calibration against gate-level switching activity (ARCHITECTURE.md §18,
[CALIBRATED_SIMULATION_ONLY]).

* train and held-out windows come from disjoint seeds with independent random streams;
* the pre-registered schedule runs from the a-priori nameplate model (off by more than 200 % on idle windows)
  to the full counter model; the model is selected by cross-validation over the training seeds only, and its
  held-out median relative error is <= 5 %;
* every coefficient is a non-negative energy per counted event, the model reads counters only (relabelling the
  windows does not change a single coefficient) and the fit is exact and reproducible;
* every window's counters come from verified ACT1 receipts and its energy from the netlist's SAIF.
"""

from __future__ import annotations

import dataclasses
from fractions import Fraction

import pytest

from hwgov.power import calibrator
from hwgov.power.calibrator import (
    ACCEPT_HELDOUT_MEDIAN,
    FEATURES,
    SCHEDULE,
    Calibration,
    calibrate,
    fit,
    nnls,
)
from hwgov.power.dataset import HELDOUT_SEEDS, TRAIN_SEEDS, Rig, Window, calibration_set
from hwgov.power.workloads import Profile

pytestmark = pytest.mark.rtl


@pytest.fixture(scope="module")
def rig() -> Rig:
    return Rig()


@pytest.fixture(scope="module")
def windows(rig: Rig) -> list[Window]:
    return calibration_set(rig)


@pytest.fixture(scope="module")
def cal(windows: list[Window], rig: Rig) -> Calibration:
    return calibrate(windows, rig.power, rig.spec)


def test_splits_are_disjoint_and_complete(windows: list[Window]) -> None:
    train, heldout = calibrator.split(windows)
    assert {w.seed for w in train} == set(TRAIN_SEEDS)
    assert {w.seed for w in heldout} == set(HELDOUT_SEEDS)
    assert not set(TRAIN_SEEDS) & set(HELDOUT_SEEDS)
    for part in (train, heldout):
        assert {w.profile for w in part} == {p.value for p in Profile}
        assert len(part) == len(Profile) * 10
    assert all(w.cycles == 1024 for w in windows)
    leaked = [dataclasses.replace(heldout[0], split="train")]
    with pytest.raises(ValueError, match="both splits"):
        calibrator.split(train + heldout + leaked)


def test_selection_uses_training_cross_validation_only(cal: Calibration) -> None:
    cv = {r.iteration.number: r.cross_validation for r in cal.results if r.cross_validation is not None}
    assert cal.selected == min(cv, key=lambda n: (cv[n], len(SCHEDULE[n].features)))
    assert cal.final.heldout.median <= ACCEPT_HELDOUT_MEDIAN
    assert cal.accepted


def test_iterations_start_far_off_and_converge(cal: Calibration) -> None:
    assert [r.iteration.number for r in cal.results] == list(range(len(SCHEDULE)))
    first, chosen = cal.results[0].heldout, cal.final.heldout
    assert first.maximum > 2  # the a-priori nameplate model misses idle windows by more than 200 %
    assert first.median > Fraction(1, 5)
    assert chosen.median < first.median / 10
    assert chosen.maximum < first.maximum / 100


def test_coefficients_are_non_negative_energies_per_event(cal: Calibration) -> None:
    beta = cal.model.coefficients
    assert set(beta) == set(cal.final.iteration.features)
    assert all(v >= 0 for v in beta.values())
    assert beta["clocked_cycles"] > 0 and beta["total_cycles"] > 0


def test_model_reads_counters_only(windows: list[Window], cal: Calibration) -> None:
    train, _ = calibrator.split(windows)
    relabelled = [dataclasses.replace(w, profile="X", declared="Y") for w in train]
    assert fit(relabelled, cal.final.iteration.features).coefficients == cal.model.coefficients
    w = train[0]
    assert cal.model.predict(w.counters) == sum(
        (beta * FEATURES[f](w.counters) for f, beta in cal.model.coefficients.items()), Fraction(0)
    )


def test_nnls_is_exact_and_respects_the_bound() -> None:
    rows = [[Fraction(1), Fraction(0)], [Fraction(0), Fraction(1)], [Fraction(1), Fraction(1)]]
    assert nnls(rows, [Fraction(2), Fraction(-1), Fraction(1)]) == [Fraction(3, 2), Fraction(0)]
    assert nnls(rows, [Fraction(1), Fraction(2), Fraction(3)]) == [Fraction(1), Fraction(2)]


def test_window_energy_is_ground_truth_from_the_netlist(windows: list[Window]) -> None:
    idle = [w for w in windows if w.profile == Profile.WHOLE_CHIP_IDLE.value]
    busy = [w for w in windows if w.profile == Profile.CAPABILITIES_RND.value]
    assert max(w.energy.total for w in idle) < min(w.energy.total for w in busy)
    for w in windows:
        assert w.energy.switching > 0 and w.energy.clock > 0 and w.energy.leakage > 0
        assert w.hidden_energy == 0
        assert (
            w.counters["active_cycles"] + w.counters["whole_chip_idle_cycles"] + w.counters["stall_cycles"]
            <= 1024
        )
