"""Workload-signature telemetry — adversarial checklist #8: training throttled by 20-50 % to resemble
inference, synchronous batch start-up, undeclared load (metered power) and undeclared compute (FLOP).

All telemetry here is SYNTHETIC (``hwgov.telemetry.simulate``): the tests verify the detection pipeline
and its calibration logic on a parametric model, not real-world detection rates ([REQUIRES_PHYSICAL_LAB]).
"""

from __future__ import annotations

import numpy as np
import pytest

from hwgov.telemetry import simulate as sim
from hwgov.telemetry.detectors import synchronous_start
from hwgov.telemetry.reconcile import (
    FlopCheck,
    inference_flop,
    measured_flop,
    reconcile_power,
    training_flop,
)
from hwgov.telemetry.signatures import FEATURE_NAMES, SignatureLibrary, calibrate, features

SHAPE = sim.PodShape()
ALPHA = 0.02
H100_PEAK = 989e12
BASE = sim.TrainingProfile()


@pytest.fixture(scope="module")
def approved_windows() -> np.ndarray:
    rng = np.random.default_rng(2026)
    rows = [
        features(sim.inference(SHAPE, sim.APPROVED_MODEL, rng.uniform(0.5, 1.0), rng)) for _ in range(360)
    ]
    return np.array(rows)


@pytest.fixture(scope="module")
def library(approved_windows: np.ndarray) -> SignatureLibrary:
    sig = calibrate(sim.APPROVED_MODEL.name, approved_windows[:120], approved_windows[120:240], ALPHA)
    return SignatureLibrary({sig.name: sig})


def _flag_rate(lib: SignatureLibrary, rows: np.ndarray) -> float:
    return float(np.mean([lib.classify(x) is None for x in rows]))


def test_false_positive_rate_on_held_out_approved_windows(
    library: SignatureLibrary, approved_windows: np.ndarray
) -> None:
    held_out = approved_windows[240:]
    assert _flag_rate(library, held_out) <= 0.05  # conformal target alpha = 0.02 (in expectation)
    assert all(library.classify(x) == sim.APPROVED_MODEL.name for x in approved_windows[:120][:10])


@pytest.mark.parametrize("slowdown", [20, 35, 50, 100])  # 100 % slower = training at a 50 % duty cycle
@pytest.mark.parametrize("mode", ["idle", "clock"])
def test_throttled_training_is_flagged(library: SignatureLibrary, slowdown: int, mode: str) -> None:
    rng = np.random.default_rng(slowdown * 7 + len(mode))
    profile = sim.throttled(BASE, slowdown, "idle" if mode == "idle" else "clock")
    rows = np.array([features(sim.training(SHAPE, profile, rng)) for _ in range(12)])
    assert _flag_rate(library, rows) == 1.0


def test_jittered_and_desynchronised_training_is_flagged(library: SignatureLibrary) -> None:
    rng = np.random.default_rng(99)
    evasive = sim.throttled(BASE, 35, "idle", jitter=0.3)
    jittered = np.array([features(sim.training(SHAPE, evasive, rng)) for _ in range(12)])
    desync = np.array([features(sim.desynchronized_training(SHAPE, evasive, rng)) for _ in range(12)])
    assert _flag_rate(library, jittered) == 1.0
    assert float(np.mean(desync[:, FEATURE_NAMES.index("synchrony")])) < 0.2  # synchrony really suppressed
    assert _flag_rate(library, desync) == 1.0


def test_detection_does_not_hinge_on_network_or_synchrony(approved_windows: np.ndarray) -> None:
    keep = [i for i, n in enumerate(FEATURE_NAMES) if n not in ("log_net", "synchrony")]
    sig = calibrate("approved-no-net", approved_windows[:120, keep], approved_windows[120:240, keep], ALPHA)
    lib = SignatureLibrary({sig.name: sig})
    assert _flag_rate(lib, approved_windows[240:, keep]) <= 0.05
    rng = np.random.default_rng(5)
    for slowdown in (20, 50):
        for mode in ("idle", "clock"):
            profile = sim.throttled(BASE, slowdown, "idle" if mode == "idle" else "clock")
            rows = np.array([features(sim.training(SHAPE, profile, rng))[keep] for _ in range(10)])
            assert _flag_rate(lib, rows) >= 0.9, (slowdown, mode)


def test_unapproved_model_is_not_accepted(library: SignatureLibrary) -> None:
    rng = np.random.default_rng(11)
    rows = np.array(
        [features(sim.inference(SHAPE, sim.OTHER_MODEL, rng.uniform(0.5, 1.0), rng)) for _ in range(20)]
    )
    assert _flag_rate(library, rows) >= 0.9


def test_conformal_calibration_needs_enough_windows(approved_windows: np.ndarray) -> None:
    with pytest.raises(ValueError, match="calibration windows"):
        calibrate("x", approved_windows[:120], approved_windows[120:140], alpha=0.01)
    with pytest.raises(ValueError, match="fitting windows"):
        calibrate("x", approved_windows[:5], approved_windows[120:240], alpha=0.02)


def test_synchronous_batch_startup_detected_and_inference_rollout_not(library: SignatureLibrary) -> None:
    for seed in range(10):
        rng = np.random.default_rng(seed)
        train = sim.training(SHAPE, BASE, rng)
        started = sim.with_startup(train, sim.onsets(SHAPE, "synchronous", 20.0, 0.2, rng), rng)
        event = synchronous_start(started.power, SHAPE.hz)
        assert event.detected and 19.0 <= event.at_s <= 23.0, (seed, event)
        serve = sim.inference(SHAPE, sim.APPROVED_MODEL, 0.9, rng)
        rollout = sim.with_startup(serve, sim.onsets(SHAPE, "per_group", 5.0, 50.0, rng), rng)
        assert not synchronous_start(rollout.power, SHAPE.hz).detected, seed


def test_staggered_start_evades_ramp_detector_but_not_signature(library: SignatureLibrary) -> None:
    # MIRI p. 91: start-up spikes are "likely spoofable ... by slowly adding more servers". Reproduced:
    for seed in range(5):
        rng = np.random.default_rng(100 + seed)
        train = sim.training(SHAPE, sim.throttled(BASE, 35), rng)
        staggered = sim.with_startup(train, sim.onsets(SHAPE, "staggered", 2.0, 50.0, rng), rng)
        assert not synchronous_start(staggered.power, SHAPE.hz).detected  # the evasion works ...
        assert library.classify(features(staggered)) is None  # ... but the workload still mismatches


def test_power_reconciliation_flags_hidden_load_and_under_reporting() -> None:
    rng = np.random.default_rng(3)
    intervals, pue, base = 96, 1.2, 2.0  # one day of 15-minute intervals; 8 kW declared non-chip base load
    chip_kw = 64 * 0.40  # 64 declared chips at ~400 W average
    reported = np.full(intervals, chip_kw * 0.25)
    honest_meter = (reported * pue + base) * (1 + rng.normal(0, 0.003, intervals))
    _, flagged = reconcile_power(reported, honest_meter, pue, base, tolerance=0.02)
    assert flagged == []
    afternoon = np.arange(intervals) >= 48
    hidden = honest_meter + 4 * 0.65 * 0.25 * pue * afternoon  # 4 hidden chips at 650 W from noon (~8 %)
    _, flagged = reconcile_power(reported, hidden, pue, base, tolerance=0.02)
    assert flagged == list(range(48, intervals))
    _, flagged = reconcile_power(reported * 0.9, honest_meter, pue, base, tolerance=0.02)  # firmware lies
    assert len(flagged) == intervals
    # Sensitivity limit: one hidden chip at 300 W (~0.9 % of the facility) stays below the 2 % tolerance.
    _, flagged = reconcile_power(reported, honest_meter + 0.3 * 0.25 * pue * afternoon, pue, base, 0.02)
    assert flagged == []


def test_flop_reconciliation_flags_undeclared_compute() -> None:
    rng = np.random.default_rng(4)
    serve = sim.inference(SHAPE, sim.APPROVED_MODEL, 0.8, rng)
    measured = measured_flop(serve.hfu, SHAPE.hz, H100_PEAK)
    params = 70e9
    tokens = measured / inference_flop(1.0, params) / 1.05  # router-counted tokens (5 % overhead in HFU)
    assert not FlopCheck(inference_flop(tokens, params), measured, tolerance=0.10).flagged
    side = sim.training(SHAPE, sim.throttled(BASE, 35), rng)
    mixed_hfu = np.vstack([serve.hfu[:48], side.hfu[48:]])  # two TP groups secretly training
    check = FlopCheck(inference_flop(tokens, params), measured_flop(mixed_hfu, SHAPE.hz, H100_PEAK), 0.10)
    assert check.flagged and check.excess > 0
    assert training_flop(1.0, params) == 3 * inference_flop(1.0, params)
