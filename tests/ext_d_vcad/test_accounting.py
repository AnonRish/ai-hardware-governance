"""VCAD accounting (PAI Steps 1-2, appendices A1/A3) and adversarial #15 — hidden compute and partial-idle
spoofing: underutilised cores booked as idle, capacity shortfalls against compute contracts and power drawn
beyond what the declared chips can draw (700 W per H100e) all fail the completeness audit.
"""

from __future__ import annotations

from fractions import Fraction

import pytest

from hwgov.annexc.schema import WorkloadClass
from hwgov.vcad.accounting import Bucket, ScopedCompute, VcadLedger, Workload, frontier_scope
from hwgov.vcad.auditing import (
    IdleClaim,
    Severity,
    check_completeness,
    check_idle_against_receipts,
    check_power,
)
from hwgov.vcad.auditing import whole_percent as pct
from hwgov.vcad.classifier import WorkloadDescriptor, classify
from hwgov.vcad.params import load_params

HOURS = 240
PERIOD = HOURS * 3_600

# PAI appendix A1 worked example: (id, type, gpu, chips, class, feeds_training, idle)
APPENDIX_ROWS = (
    ("frontier-run", "rnd", "GB200", 129_000, WorkloadClass.CAPABILITIES_RND, False, False),
    ("experiments", "rnd", "TPUv7", 543_000, WorkloadClass.CAPABILITIES_RND, False, False),
    (
        "serving-trained-on",
        "external_inference",
        "Trainium2",
        70_000,
        WorkloadClass.EXTERNAL_INFERENCE,
        True,
        False,
    ),
    ("serving", "external_inference", "Trainium2", 720_000, WorkloadClass.EXTERNAL_INFERENCE, False, False),
    ("safeguards", "monitoring", "H100", 100_000, WorkloadClass.SAFEGUARD_MONITOR, False, False),
    ("non-cap-rnd", "rnd", "H100", 100_000, WorkloadClass.NON_CAP_SAFETY_RND, False, False),
    ("idle", "idle", "H100", 174_000, WorkloadClass.UNKNOWN_OR_AMBIGUOUS, False, True),
)


def appendix_ledger() -> VcadLedger:
    ledger = VcadLedger(load_params().chip_conversion_ratios)
    for wid, wtype, gpu, chips, cls, feeds, idle in APPENDIX_ROWS:
        transcript = f"s3://transcripts/{wid}" if wtype.endswith("inference") else None
        ledger.log(
            Workload(
                wid,
                wtype,
                "team",
                gpu,
                0,
                PERIOD,
                chips,
                cls,
                transcript_ref=transcript,
                feeds_training=feeds,
                idle=idle,
            )
        )
    return ledger


def test_appendix_a1_example_reproduces_exactly() -> None:
    ledger = appendix_ledger()
    hours = ledger.h100e_hours(0, PERIOD)
    assert hours[Bucket.CAPABILITIES_RND] == 77_400_000 + 303_645_600
    assert hours[Bucket.TRAINED_ON] == 11_088_000
    assert hours[Bucket.SERVING_CUSTOMERS] == 114_048_000
    assert hours[Bucket.SAFEGUARD_CLASSIFIERS] == hours[Bucket.NON_CAPABILITIES_RND] == 24_000_000
    assert hours[Bucket.IDLE] == 41_760_000
    total = sum(hours.values(), Fraction(0))
    assert total == 595_941_600  # "≈ 596M H100e-hours"
    shares = {b: pct(100 * s) for b, s in ledger.allocation(0, PERIOD).items()}
    assert shares == {
        Bucket.CAPABILITIES_RND: 64,
        Bucket.TRAINED_ON: 2,
        Bucket.SERVING_CUSTOMERS: 19,
        Bucket.SAFEGUARD_CLASSIFIERS: 4,
        Bucket.NON_CAPABILITIES_RND: 4,
        Bucket.IDLE: 7,
        Bucket.INTERNAL_INFERENCE_NONCAP: 0,
    }
    assert pct(100 * ledger.capabilities_share(0, PERIOD)) == 66  # 64 % + 2 % "red"


def test_period_clipping_and_exact_ratios() -> None:
    ledger = VcadLedger({"H100": Fraction(1), "TPUv7": Fraction(233, 100)})
    ledger.log(Workload("w", "rnd", "u", "TPUv7", 1_000, 8_200, 3, WorkloadClass.CAPABILITIES_RND))
    hours = ledger.h100e_hours(3_600, 7_200)  # only one hour of the workload falls in the window
    assert hours[Bucket.CAPABILITIES_RND] == 3 * Fraction(233, 100)


@pytest.mark.parametrize(
    "workload",
    [
        Workload(
            "x", "external_inference", "u", "H100", 0, 10, 1, WorkloadClass.EXTERNAL_INFERENCE
        ),  # no transcript
        Workload(
            "x",
            "external_inference",
            "u",
            "H100",
            0,
            10,
            1,
            WorkloadClass.EXTERNAL_INFERENCE,
            zdr=True,
            transcript_ref="kept",
        ),  # ZDR keeps no transcript
        Workload("x", "rnd", "u", "B300", 0, 10, 1, WorkloadClass.CAPABILITIES_RND),  # unpublished ratio
        Workload("x", "rnd", "u", "H100", 10, 10, 1, WorkloadClass.CAPABILITIES_RND),  # empty window
        Workload("x", "rnd", "u", "H100", 0, 10, 1, WorkloadClass.NON_CAP_SAFETY_RND, idle=True),  # idle R&D?
        Workload("x", "idle", "u", "H100", 0, 10, 1, WorkloadClass.UNKNOWN_OR_AMBIGUOUS),  # idle without flag
        Workload("x", "training", "u", "H100", 0, 10, 1, WorkloadClass.CAPABILITIES_RND),  # unknown type
    ],
)
def test_ledger_rejects_malformed_rows(workload: Workload) -> None:
    reasons = r"transcript|conversion ratio|positive duration|booked as idle|unknown workload type"
    with pytest.raises(ValueError, match=reasons):
        VcadLedger({"H100": Fraction(1)}).log(workload)


def test_underutilised_cores_reported_as_idle_are_capabilities_and_contradict_the_silicon() -> None:
    claimed = classify(WorkloadDescriptor("idle", hardware_whole_chip_idle=False))
    assert claimed.default_applied and claimed.capabilities
    assert classify(WorkloadDescriptor("idle", hardware_whole_chip_idle=True)).bucket == Bucket.IDLE
    # The meters credit idle only for whole-chip idle stretches; a claim above the receipt is a violation.
    chip = bytes(32)
    assert check_idle_against_receipts([IdleClaim(chip, 1_000, 1_000, 10_000)]) == []
    (finding,) = check_idle_against_receipts([IdleClaim(chip, 4_000, 1_000, 10_000)])
    assert finding.severity == Severity.VIOLATION and finding.attacks == ("2",)


def test_capacity_shortfall_against_contracts_fails_completeness() -> None:
    ledger = appendix_ledger()
    for gpu, chips in (("GB200", 129_000), ("TPUv7", 543_000), ("Trainium2", 790_000), ("H100", 374_000)):
        ledger.add_contract("cloud", gpu, chips, 0, PERIOD)
    assert check_completeness(ledger.capacity_records(0, PERIOD)) == []
    ledger.add_contract("second-cloud", "H100", 50_000, 0, PERIOD)  # 50k H100s never reported: hidden compute
    findings = check_completeness(ledger.capacity_records(0, PERIOD))
    assert [f.detail.split(":")[0] for f in findings] == ["H100"] and "1" in findings[0].attacks
    overreport = VcadLedger({"H100": Fraction(1)})
    overreport.log(Workload("w", "rnd", "u", "H100", 0, 3_600, 10, WorkloadClass.NON_CAP_SAFETY_RND))
    overreport.add_contract("cloud", "H100", 5, 0, 3_600)
    assert "exceeds" in check_completeness(overreport.capacity_records(0, 3_600))[0].detail


def test_power_beyond_700w_per_h100e_reveals_hidden_or_fake_idle_compute() -> None:
    ledger = VcadLedger({"H100": Fraction(1)})
    ledger.log(Workload("a", "rnd", "u", "H100", 0, 3_600, 1_000, WorkloadClass.CAPABILITIES_RND))
    ledger.log(
        Workload("i", "idle", "u", "H100", 0, 3_600, 1_000, WorkloadClass.UNKNOWN_OR_AMBIGUOUS, idle=True)
    )
    pue = Fraction(12, 10)
    expected_kwh = (1_000 * 700 + 1_000 * 70) * pue / 1000
    assert check_power([ledger.power_record("dc", expected_kwh, 0, 3_600, pue)]) == []
    # The "idle" half actually ran at full power: metered energy exceeds what the declared use can draw.
    (finding,) = check_power([ledger.power_record("dc", 2_000 * 700 * pue / 1000, 0, 3_600, pue)])
    assert finding.severity == Severity.VIOLATION and {"1", "2"} <= set(finding.attacks)


def test_frontier_scope_excludes_external_serving_of_own_models() -> None:
    covered, excluded = frontier_scope(
        [
            ScopedCompute(
                "own-dc", Fraction(2_000_000), rented=False, operated_externally_for_own_models=False
            ),
            ScopedCompute(
                "rented-iaas", Fraction(1_000_000), rented=True, operated_externally_for_own_models=False
            ),
            ScopedCompute(
                "partner-serving", Fraction(270_000), rented=False, operated_externally_for_own_models=True
            ),
        ]
    )
    assert covered == 3_000_000 and excluded == ["partner-serving"]
