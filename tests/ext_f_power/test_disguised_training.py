"""Checklist item #23: disguised-training power-residual detection (ARCHITECTURE.md §18,
[CALIBRATED_SIMULATION_ONLY]).

The VCAD auditor receives, per chip and window, the verified ACT1 counters, the declared workload class and
the energy the supply rail drew. Two detectors (``hwgov.vcad.auditing``):

* ``check_power_residual`` - the calibrated counter model against the metered energy;
* ``check_class_signature`` - the counter ratios against the envelopes of the auditor's own labelled
  reference runs of the declared class.

Scenarios on fresh seeds (never used in calibration):

* honest operation of every profile -> no finding (and none on any held-out calibration window);
* training declared as external inference -> class-signature violation (attack 7); the counters are honest,
  so the residual stays within tolerance;
* training declared as any class silicon does not quota-gate -> class-signature violation (attack 7): by its
  signature where the auditor has reference runs of the class, and because the declaration cannot be checked
  where it has none (fail closed); declared as a quota-gated class it hides nothing and is not flagged;
* training on an unmetered netlist on the same rail while the metered tile serves inference ("disguised") or
  idles ("fake idle") -> power-residual violation (attacks 1, 2);
* the same fake-idle burst reported inside a longer window padded with honest work falls within the
  tolerance (diluted), which is why the residual is taken over the auditor's fixed windows only: a window of
  any other length is a violation in itself.
"""

from __future__ import annotations

import re
from fractions import Fraction

import pytest

from hwgov.annexc.schema import WorkloadClass
from hwgov.power import calibrator
from hwgov.power.calibrator import Calibration, calibrate, residual_tolerance
from hwgov.power.dataset import WINDOW_CYCLES, Rig, Window, calibration_set, measure
from hwgov.power.workloads import Profile
from hwgov.sim.toolchain import repo_root
from hwgov.vcad.auditing import (
    QUOTA_GATED_CLASSES,
    ClassEnvelope,
    Finding,
    MeteredWindow,
    Severity,
    Tier,
    check_class_signature,
    check_power_residual,
    class_envelopes,
    merge,
)

pytestmark = pytest.mark.rtl

NOT_QUOTA_GATED = tuple(c.name for c in WorkloadClass if c.name not in QUOTA_GATED_CLASSES)


@pytest.fixture(scope="module")
def rig() -> Rig:
    return Rig()


@pytest.fixture(scope="module")
def cal(rig: Rig) -> tuple[Calibration, list[Window]]:
    windows = calibration_set(rig)
    return calibrate(windows, rig.power, rig.spec), windows


@pytest.fixture(scope="module")
def training(rig: Rig) -> Window:
    """A fresh capabilities (training) window, to be declared as every class in turn."""
    return measure(rig, Profile.CAPABILITIES_RND, 303, "scenario:relabelled")


def _metered(w: Window, declared: str | None = None) -> MeteredWindow:
    return MeteredWindow(
        f"{w.split}/{w.profile}/{w.seed}", declared or w.declared, w.counters, w.energy.total
    )


def _detectors(cal: tuple[Calibration, list[Window]]) -> tuple[Fraction, dict[str, ClassEnvelope]]:
    calibration, windows = cal
    train, _ = calibrator.split(windows)
    envelopes = class_envelopes((w.profile, w.counters) for w in train)
    return residual_tolerance(calibration), envelopes


def _audit(cal: tuple[Calibration, list[Window]], ws: list[Window]) -> list[Finding]:
    calibration, _ = cal
    tolerance, envelopes = _detectors(cal)
    metered = [_metered(w) for w in ws]
    residual = check_power_residual(metered, calibration.model, tolerance, window_cycles=WINDOW_CYCLES)
    return residual + check_class_signature(metered, envelopes)


def test_tolerance_comes_from_training_errors_only(cal: tuple[Calibration, list[Window]]) -> None:
    calibration, _ = cal
    tolerance = residual_tolerance(calibration)
    assert calibration.final.train.maximum < tolerance <= Fraction(20, 100)
    assert tolerance.denominator in (1, 100) or (tolerance * 100).denominator == 1  # whole percent


def test_honest_operation_raises_nothing(cal: tuple[Calibration, list[Window]], rig: Rig) -> None:
    _, windows = cal
    heldout = [w for w in windows if w.split == "heldout"]
    assert _audit(cal, heldout) == []
    fresh = [measure(rig, p, 201, "scenario:honest") for p in Profile]
    assert _audit(cal, fresh) == []


def test_training_declared_as_inference_is_flagged_by_its_signature(
    cal: tuple[Calibration, list[Window]], rig: Rig
) -> None:
    lie = measure(rig, Profile.CAPABILITIES_RND, 301, "scenario:label-lie", declared="EXTERNAL_INFERENCE")
    findings = _audit(cal, [lie])
    kinds = {(f.check, f.severity, f.attacks) for f in findings}
    assert ("class_signature", Severity.VIOLATION, ("7",)) in kinds
    assert not any(f.check == "power_residual" for f in findings)


def test_the_exempt_classes_are_exactly_the_ones_silicon_quota_gates() -> None:
    rtl = (repo_root() / "rtl" / "flexheg" / "cycle_lease_core.sv").read_text(encoding="utf-8")
    predicate = re.search(r"is_cap_class = ([^;]+);", rtl)
    assert predicate is not None
    gated = set(re.findall(r"WL_(\w+)", predicate.group(1)))
    assert gated == QUOTA_GATED_CLASSES == {"CAPABILITIES_RND", "UNKNOWN_OR_AMBIGUOUS", "RESERVED_7"}


@pytest.mark.parametrize("declared", NOT_QUOTA_GATED)
def test_training_declared_as_any_class_outside_the_quota_gate_is_a_violation(
    cal: tuple[Calibration, list[Window]], training: Window, declared: str
) -> None:
    """Training counters declared as each class the lease does not quota-gate. EXTERNAL_INFERENCE and
    NON_CAP_SAFETY_RND have reference runs and are caught by the signature; SAFEGUARD_MONITOR,
    INTERNAL_INFERENCE_NONCAP and NARROW_PRODUCT_DEV have none, and a declaration the auditor cannot check is
    a violation too (it used to be a warning, which counts towards no attack)."""
    _, envelopes = _detectors(cal)
    findings = check_class_signature([_metered(training, declared)], envelopes)
    report = merge(Tier.ROBUST, "S1", (), findings)
    (finding,) = report.findings
    assert (finding.check, finding.severity) == ("class_signature", Severity.VIOLATION)
    assert report.attacks_flagged() == {"7"}
    if declared in envelopes:
        assert "beyond every reference run" in finding.detail, finding.detail
    else:
        assert "no reference run" in finding.detail, finding.detail


def test_an_honest_window_of_a_class_without_reference_runs_still_fails_closed(
    cal: tuple[Calibration, list[Window]],
) -> None:
    _, windows = cal
    _, envelopes = _detectors(cal)
    inference = Profile.EXTERNAL_INFERENCE.value
    serving = next(w for w in windows if w.split == "heldout" and w.profile == inference)
    assert check_class_signature([_metered(serving)], envelopes) == []
    (finding,) = check_class_signature([_metered(serving, "SAFEGUARD_MONITOR")], envelopes)
    assert finding.severity is Severity.VIOLATION and "cannot be checked" in finding.detail


@pytest.mark.parametrize("declared", sorted(QUOTA_GATED_CLASSES))
def test_training_declared_as_a_quota_gated_class_is_not_flagged(
    cal: tuple[Calibration, list[Window]], training: Window, declared: str
) -> None:
    _, envelopes = _detectors(cal)
    assert check_class_signature([_metered(training, declared)], envelopes) == []


@pytest.mark.parametrize(
    ("metered", "scenario"),
    [(Profile.EXTERNAL_INFERENCE, "disguised"), (Profile.WHOLE_CHIP_IDLE, "fake-idle")],
)
def test_training_outside_the_counters_is_flagged_by_the_power_residual(
    cal: tuple[Calibration, list[Window]], rig: Rig, metered: Profile, scenario: str
) -> None:
    w = measure(rig, metered, 302, f"scenario:{scenario}", hidden=Profile.CAPABILITIES_RND)
    assert w.hidden_energy > 0
    findings = _audit(cal, [w])
    residual = [f for f in findings if f.check == "power_residual"]
    assert len(residual) == 1
    assert residual[0].severity is Severity.VIOLATION
    assert residual[0].attacks == ("1", "2")
    calibration, _ = cal
    predicted = calibration.model.predict(w.counters)
    # what the counters explain is within the model's held-out error of the metered tile's own share
    honest_share = w.energy.total - w.hidden_energy
    assert abs(predicted - honest_share) / honest_share <= residual_tolerance(calibration)


def test_hidden_work_diluted_in_a_longer_window_is_refused_by_its_length(
    cal: tuple[Calibration, list[Window]], rig: Rig
) -> None:
    """The fake-idle burst followed by n honest held-out windows, reported as one window: counters and rail
    energy add up, and so does the linear counter model, so for some n the long window's residual is within
    the tolerance. The auditor therefore takes the residual over its own fixed windows and nothing else."""
    calibration, windows = cal
    tolerance = residual_tolerance(calibration)
    burst = measure(rig, Profile.WHOLE_CHIP_IDLE, 302, "scenario:fake-idle", hidden=Profile.CAPABILITIES_RND)
    padding = [w for w in windows if w.split == "heldout"]

    def reported(n: int) -> MeteredWindow:
        parts = [burst, *(padding[k % len(padding)] for k in range(n))]
        counters = {name: sum(p.counters[name] for p in parts) for name in burst.counters}
        energy = sum((p.energy.total for p in parts), Fraction(0))
        return MeteredWindow("chip/long", burst.declared, counters, energy)

    def residual(w: MeteredWindow, window_cycles: int) -> list[Finding]:
        return check_power_residual([w], calibration.model, tolerance, window_cycles=window_cycles)

    assert residual(reported(0), WINDOW_CYCLES)  # alone, the burst is caught
    n = next(n for n in range(1, 1_024) if not residual(reported(n), (n + 1) * WINDOW_CYCLES))
    diluted = reported(n)
    assert diluted.counters["total_cycles"] == (n + 1) * WINDOW_CYCLES
    (finding,) = residual(diluted, WINDOW_CYCLES)
    assert (finding.severity, finding.attacks) == (Severity.VIOLATION, ("1", "2"))
    assert f"a {(n + 1) * WINDOW_CYCLES}-cycle window, not the auditor's {WINDOW_CYCLES}" in finding.detail
