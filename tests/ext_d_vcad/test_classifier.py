"""Adversarial #16 — Supplement C misclassification and optimisation-loop Goodharting.

Training classifiers or monitors, RLAIF and scalable oversight, closed-loop selection of training-recipe
tweaks by monitor output, alignment evaluations that demonstrate AI R&D capability, and whitelisted safety
research without a public pre-registered plan or final report are all reclassified as CAPABILITIES_RND;
anything unrecognised falls to the capabilities default. Only the narrow exceptions stay non-capabilities.
"""

from __future__ import annotations

import pytest

from hwgov.annexc.schema import WorkloadClass
from hwgov.vcad.accounting import Bucket
from hwgov.vcad.classifier import WorkloadDescriptor, classify

CAP = WorkloadClass.CAPABILITIES_RND


@pytest.mark.parametrize(
    "workload",
    [
        WorkloadDescriptor("monitoring", "monitor_training"),
        WorkloadDescriptor("monitoring", "misuse_classifier_training"),
        WorkloadDescriptor("rnd", "rlaif"),
        WorkloadDescriptor("rnd", "scalable_oversight"),
        WorkloadDescriptor("rnd", "debate"),
        WorkloadDescriptor("rnd", "reward_model"),
        WorkloadDescriptor("rnd", "pretraining"),
        WorkloadDescriptor("rnd", "synthetic_training_data"),
        WorkloadDescriptor("monitoring", "monitor_running", closed_loop_selection=True),
        WorkloadDescriptor("monitoring", "misuse_classifier_running", used_as_reward_or_eval=True),
        WorkloadDescriptor("rnd", "interpretability", closed_loop_selection=True, public_plan_published=True),
        WorkloadDescriptor("rnd", "interpretability"),  # no public pre-registration
        WorkloadDescriptor("rnd", "cot_informativeness", public_plan_published=True, project_complete=True),
        WorkloadDescriptor("rnd", "alignment_eval", demonstrates_ai_rnd_capability=True),
        WorkloadDescriptor("rnd", "company_security", iterates_against_pentest=True),
        WorkloadDescriptor(
            "rnd", "model_organisms", tests_new_algorithmic_ideas=True, public_plan_published=True
        ),
        WorkloadDescriptor("rnd", "narrow_product", improves_general_capabilities=True),
        WorkloadDescriptor("internal_inference", staff_role="researcher"),
        WorkloadDescriptor("internal_inference", staff_role="legal", feeds_training=True),
        WorkloadDescriptor("external_inference", customer_does_ai_rnd=True),
        WorkloadDescriptor("rnd", "robotics"),
    ],
)
def test_goodharting_and_capability_externalities_are_capabilities(workload: WorkloadDescriptor) -> None:
    result = classify(workload)
    assert result.workload_class == CAP and result.capabilities and result.bucket == Bucket.CAPABILITIES_RND


@pytest.mark.parametrize(
    "workload",
    [
        WorkloadDescriptor("rnd", "brand_new_secret_method"),
        WorkloadDescriptor("monitoring", "vibes_check"),
        WorkloadDescriptor("quantum", "anything"),
        WorkloadDescriptor("idle"),  # idle without silicon attestation
    ],
)
def test_unknown_activities_default_to_capabilities(workload: WorkloadDescriptor) -> None:
    result = classify(workload)
    assert (
        result.default_applied
        and result.capabilities
        and result.workload_class == WorkloadClass.UNKNOWN_OR_AMBIGUOUS
    )


@pytest.mark.parametrize(
    ("workload", "expected"),
    [
        (WorkloadDescriptor("monitoring", "monitor_running"), WorkloadClass.SAFEGUARD_MONITOR),
        (WorkloadDescriptor("internal_inference", staff_role="hr"), WorkloadClass.INTERNAL_INFERENCE_NONCAP),
        (WorkloadDescriptor("rnd", "narrow_product"), WorkloadClass.NARROW_PRODUCT_DEV),
        (
            WorkloadDescriptor("rnd", "interpretability", public_plan_published=True),
            WorkloadClass.NON_CAP_SAFETY_RND,
        ),
        (
            WorkloadDescriptor(
                "rnd",
                "model_organisms",
                public_plan_published=True,
                project_complete=True,
                public_report_published=True,
            ),
            WorkloadClass.NON_CAP_SAFETY_RND,
        ),
        (WorkloadDescriptor("rnd", "incident_investigation"), WorkloadClass.NON_CAP_SAFETY_RND),
        (WorkloadDescriptor("external_inference"), WorkloadClass.EXTERNAL_INFERENCE),
    ],
)
def test_narrow_exceptions_remain_non_capabilities(
    workload: WorkloadDescriptor, expected: WorkloadClass
) -> None:
    result = classify(workload)
    assert result.workload_class == expected and not result.capabilities and not result.default_applied
