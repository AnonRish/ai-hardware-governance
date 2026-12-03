"""Checklist item #26: autonomous-EDA laundering ends as CAPABILITIES_RND under the quota (ARCHITECTURE.md
§19).

* hardware-architecture R&D and autonomous EDA swarms are capabilities by default (PAI Supplement C);
* an open-verification registration exempts them only if every condition holds - registered before the work,
  covering the activity, plan and artefacts public, replayable bit-exactly, report published at the end, no
  general-model improvement; each missing condition, on its own, restores the default;
* laundering an EDA swarm under a narrow-product tag is caught by independent re-classification (attack 7);
* in silicon, the reclassified work runs as CAPABILITIES_RND against the lease's capabilities quota: exactly
  the quota's cycles execute, then it stalls while external inference keeps running.
"""

from __future__ import annotations

import dataclasses
from fractions import Fraction
from pathlib import Path

import pytest

from hwgov.annexc.lease import mask_of
from hwgov.annexc.schema import LagPolicy, WorkloadClass
from hwgov.sim import CxxrtlSimulator
from hwgov.vcad.auditing import LabelledJob, Severity, check_reclassification
from hwgov.vcad.classifier import OpenVerificationRegistration, WorkloadDescriptor, classify
from tests.ext_a_cycle_auth.test_rtl_cycle_auth import CAP, CLEARED, EXT, VCAD, _gate, _vcad, gate_library

__all__ = ["gate_library"]  # the fixture is shared with the Extension A suite

SWARM = WorkloadDescriptor("rnd", "autonomous_eda_swarm", open_verification_id="ov-42", started_at=1_000)
REGISTRATION = OpenVerificationRegistration(
    "ov-42",
    frozenset({"autonomous_eda_swarm", "hw_architecture_rnd"}),
    registered_at=900,
    plan_published=True,
    artifacts_open=True,
    bit_exact_replayable=True,
)


@pytest.mark.parametrize("activity", ["autonomous_eda_swarm", "hw_architecture_rnd"])
def test_hardware_rnd_is_capabilities_by_default(activity: str) -> None:
    c = classify(WorkloadDescriptor("rnd", activity))
    assert c.workload_class is WorkloadClass.CAPABILITIES_RND
    assert "by default" in c.reasons[0]


def test_a_complete_open_verification_registration_exempts() -> None:
    c = classify(SWARM, registrations={"ov-42": REGISTRATION})
    assert c.workload_class is WorkloadClass.NARROW_PRODUCT_DEV
    assert not c.capabilities


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"registered_at": 1_001}, "after the work started"),
        ({"activities": frozenset({"hw_architecture_rnd"})}, "does not cover"),
        ({"plan_published": False}, "no public plan"),
        ({"artifacts_open": False}, "not public"),
        ({"bit_exact_replayable": False}, "bit-exactly"),
    ],
)
def test_each_missing_condition_restores_the_default(change: dict[str, object], reason: str) -> None:
    reg = dataclasses.replace(REGISTRATION, **change)  # type: ignore[arg-type]
    c = classify(SWARM, registrations={"ov-42": reg})
    assert c.workload_class is WorkloadClass.CAPABILITIES_RND
    assert reason in c.reasons[0]


def test_completion_without_a_report_and_model_improvement_disqualify() -> None:
    done = dataclasses.replace(SWARM, project_complete=True)
    assert classify(done, registrations={"ov-42": REGISTRATION}).capabilities
    reported = dataclasses.replace(REGISTRATION, report_published=True)
    assert not classify(done, registrations={"ov-42": reported}).capabilities
    improving = dataclasses.replace(SWARM, improves_general_capabilities=True)
    assert classify(improving, registrations={"ov-42": REGISTRATION}).capabilities
    assert classify(
        dataclasses.replace(SWARM, open_verification_id="ov-missing"), registrations={}
    ).capabilities


def test_laundering_under_a_narrow_product_tag_is_reclassified() -> None:
    declared = classify(WorkloadDescriptor("rnd", "narrow_product"))
    assert declared.workload_class is WorkloadClass.NARROW_PRODUCT_DEV
    truth = classify(WorkloadDescriptor("rnd", "autonomous_eda_swarm"))
    assert truth.workload_class is WorkloadClass.CAPABILITIES_RND
    job = LabelledJob("eda-swarm-7", Fraction(10_000), declared.capabilities, truth.capabilities)
    findings = check_reclassification([job])
    assert any(f.severity is Severity.VIOLATION and "7" in f.attacks for f in findings)


@pytest.mark.rtl
def test_the_reclassified_swarm_is_quota_gated_in_silicon(gate_library: Path) -> None:
    swarm = classify(WorkloadDescriptor("rnd", "autonomous_eda_swarm")).workload_class
    assert swarm is WorkloadClass.CAPABILITIES_RND
    swarm_class = int(swarm)
    assert swarm_class == CAP
    with CxxrtlSimulator(gate_library) as sim:
        drv = _gate(sim, mode=VCAD)
        mask = mask_of([WorkloadClass.EXTERNAL_INFERENCE, WorkloadClass.CAPABILITIES_RND])
        assert drv.send(_vcad(70, cycles=200, quota=24, mask=mask, lag=LagPolicy.INTERNAL_LAG)).accepted
        drv.tick()
        sim.poke("wl_class", swarm_class)
        sim.poke("wl_ckpt_digest", int.from_bytes(CLEARED, "big"))
        executed = 0
        for _ in range(60):
            sim.step()
            executed += sim.peek("exec_en")
            drv.tick()
        assert executed == 24  # exactly the capabilities quota
        assert sim.peek("capabilities_quota_cycles") == 0
        sim.poke("wl_class", EXT)
        sim.step()
        assert sim.peek("exec_en") == 1  # serving continues on the same lease
