"""PAI Supplement C classifier: what counts as a capabilities activity (by Westover & Sheffield; paraphrased
in ``docs/fetched/supplements-a-to-d.md``).

Philosophy encoded here: **false positives over false negatives** and **capabilities by default**. A workload
is non-capabilities only if it positively fits one of four exceptions — whole-chip idle, narrow product
development, serving customers, narrow safety activities — and does not improve general capabilities. In
particular:

* external inference is capabilities if the company outsources capabilities work to the customer, trains on
  (or iterates against) the traffic ("trained on"), or the customer does central AI R&D;
* *running* monitors / misuse classifiers is non-capabilities; *training* them, using them as reward models or
  capability evaluations, or any closed loop that selects training-recipe tweaks by their output, is
  capabilities;
* internal inference is capabilities except for non-scientist, non-AI-R&D staff (legal, marketing, HR,
  communications);
* whitelisted safety research (interpretability, CoT informativeness, model persona, model organisms without
  new algorithmic ideas, theoretical alignment) counts only with a **public project plan at the start and a
  detailed public results report at the end** — a missing artefact reclassifies the work as capabilities;
* hardware-architecture R&D and autonomous EDA swarms (agents that design chips) are capabilities by default;
  only a complete open-verification pre-registration exempts them (Extension G, ARCHITECTURE.md §19);
* everything unrecognised is ``UNKNOWN_OR_AMBIGUOUS`` and billed as capabilities.

The vocabulary below is the controlled activity tag set that workload metadata must use; an unknown tag is
itself a reason for the capabilities default. This is a policy engine over declared metadata; whether the
declaration is truthful is checked by independent re-classification and auditing (``hwgov.vcad.auditing``).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from hwgov.annexc.schema import WorkloadClass
from hwgov.vcad.accounting import Bucket, bucket_for

CENTRAL_CAPABILITIES = frozenset(
    {
        "pretraining",
        "post_training",
        "distillation",
        "capability_eval",
        "benchmark_building",
        "kernel_optimization",
        "inference_optimization",
        "ai_rnd_experiment",
        "coding_scaffold",
        "ai_rnd_scaffold",
        "accelerator_design",
        "rnd_data_creation",
        "rl_environment_creation",
        "data_filtering",
        "data_grading",
        "ai_grading_for_training",
        "synthetic_training_data",
    }
)
SAFETY_THAT_IMPROVES_CAPABILITIES = frozenset(
    {
        "debate",
        "scalable_oversight",
        "reward_model",
        "conceptual_reasoning",
        "control_eval",
        "monitor_eval",
        "dangerous_capability_eval",
        "constitutional_ai",
        "rlaif",
        "monitor_training",
        "misuse_classifier_training",
        "jailbreak_robustness_training",
        "rl_environment_fix",
    }
)
PRODUCT_THAT_IMPROVES_CAPABILITIES = frozenset(
    {
        "domain_capability_training",
        "research_scaffold_product",
        "robotics",
        "voice_model",
        "video_model",
        "image_model",
    }
)
NARROW_PRODUCT = frozenset(
    {"narrow_product", "narrow_model", "product_integration", "customer_narrow_finetune"}
)
WHITELISTED_SAFETY_RESEARCH = frozenset(
    {
        "interpretability",
        "cot_informativeness",
        "model_persona",
        "model_organisms",
        "theoretical_alignment",
    }
)
OTHER_NARROW_SAFETY = frozenset({"alignment_eval", "company_security", "incident_investigation"})
MONITOR_RUNNING = frozenset({"monitor_running", "misuse_classifier_running", "jailbreak_classifier_running"})
NONCAP_STAFF_ROLES = frozenset({"legal", "marketing", "hr", "communications"})


@dataclass(frozen=True)
class WorkloadDescriptor:
    """Declared metadata of one workload (PAI Step 1 fields plus the Supplement C questions)."""

    workload_type: str  # rnd | external_inference | internal_inference | monitoring | idle
    activity: str = ""
    feeds_training: bool = False
    closed_loop_selection: bool = False
    used_as_reward_or_eval: bool = False
    customer_does_ai_rnd: bool = False
    outsourced_by_company: bool = False
    staff_role: str | None = None
    hardware_whole_chip_idle: bool = False
    improves_general_capabilities: bool = False
    tests_new_algorithmic_ideas: bool = False
    demonstrates_ai_rnd_capability: bool = False
    iterates_against_pentest: bool = False
    public_plan_published: bool = False
    public_report_published: bool = False
    project_complete: bool = False
    # Extension G: hardware R&D under an open-verification registration, and when the work started (unix s)
    open_verification_id: str | None = None
    started_at: int = 0


@dataclass(frozen=True)
class Classification:
    """Outcome for one workload. ``workload_class`` is ``None`` only for silicon-attested whole-chip idle
    time, which has no workload class: the hardware meters it separately (``vcad_meter`` idle rule)."""

    workload_class: WorkloadClass | None
    trained_on: bool = False
    reasons: tuple[str, ...] = ()
    default_applied: bool = False

    @property
    def idle(self) -> bool:
        return self.workload_class is None

    @property
    def capabilities(self) -> bool:
        return self.bucket.capabilities

    @property
    def bucket(self) -> Bucket:
        if self.workload_class is None:
            return Bucket.IDLE
        return bucket_for(self.workload_class, feeds_training=self.trained_on)


IDLE = Classification(None, reasons=("whole-chip idle (silicon-attested by the idle meter)",))


def _cap(reason: str) -> Classification:
    return Classification(WorkloadClass.CAPABILITIES_RND, reasons=(reason,))


def _unknown(reason: str) -> Classification:
    return Classification(WorkloadClass.UNKNOWN_OR_AMBIGUOUS, reasons=(reason,), default_applied=True)


def classify(
    w: WorkloadDescriptor, registrations: Mapping[str, OpenVerificationRegistration] | None = None
) -> Classification:
    """Supplement C decision procedure; anything not positively within an exception is capabilities.
    ``registrations`` are the public open-verification pre-registrations (Extension G) by id."""
    if w.workload_type == "rnd" and w.activity in HARDWARE_RND:
        return _hardware_rnd(w, registrations or {})
    handler = _HANDLERS.get(w.workload_type)
    if handler is None:
        return _unknown(f"unknown workload type {w.workload_type!r}")
    return handler(w)


def _idle(w: WorkloadDescriptor) -> Classification:
    if w.hardware_whole_chip_idle:
        return IDLE
    return _unknown(
        "claimed idle without silicon-attested whole-chip idle (an underutilised core is not idle)"
    )


def _external(w: WorkloadDescriptor) -> Classification:
    if w.outsourced_by_company:
        return _cap("company outsourced capabilities work to this customer")
    if w.customer_does_ai_rnd:
        return _cap("customer performs central AI R&D (refuse or bill as capabilities)")
    if w.feeds_training:
        return Classification(
            WorkloadClass.EXTERNAL_INFERENCE,
            trained_on=True,
            reasons=("external inference trained on / iterated against",),
        )
    return Classification(WorkloadClass.EXTERNAL_INFERENCE, reasons=("serving customers",))


def _monitoring(w: WorkloadDescriptor) -> Classification:
    if w.activity in MONITOR_RUNNING:
        if w.closed_loop_selection or w.used_as_reward_or_eval:
            return _cap("monitor used to select training-recipe tweaks / as reward or capability evaluation")
        return Classification(
            WorkloadClass.SAFEGUARD_MONITOR, reasons=("running monitors / misuse classifiers",)
        )
    if w.activity in {"monitor_training", "misuse_classifier_training"}:
        return _cap("training monitors or classifiers is capabilities work")
    return _unknown(f"unrecognised monitoring activity {w.activity!r}")


def _internal(w: WorkloadDescriptor) -> Classification:
    if w.staff_role in NONCAP_STAFF_ROLES and not w.feeds_training:
        return Classification(WorkloadClass.INTERNAL_INFERENCE_NONCAP, reasons=(f"{w.staff_role} staff",))
    if w.activity in WHITELISTED_SAFETY_RESEARCH | OTHER_NARROW_SAFETY:
        return _safety(w)
    return _cap("internal inference for scientists / AI R&D")


_CAPABILITY_SETS = (
    (CENTRAL_CAPABILITIES, "central capabilities activity"),
    (SAFETY_THAT_IMPROVES_CAPABILITIES, "safety work that may improve capabilities"),
    (PRODUCT_THAT_IMPROVES_CAPABILITIES, "product work that may improve capabilities"),
)


def _rnd(w: WorkloadDescriptor) -> Classification:
    for activities, label in _CAPABILITY_SETS:
        if w.activity in activities:
            return _cap(f"{label}: {w.activity}")
    if w.activity in NARROW_PRODUCT:
        if w.improves_general_capabilities:
            return _cap("narrow product work that improves general capabilities")
        return Classification(WorkloadClass.NARROW_PRODUCT_DEV, reasons=("narrow product development",))
    if w.activity in WHITELISTED_SAFETY_RESEARCH | OTHER_NARROW_SAFETY:
        return _safety(w)
    return _unknown(f"unrecognised R&D activity {w.activity!r} (presumptively capabilities)")


def _safety(w: WorkloadDescriptor) -> Classification:
    whitelisted = w.activity in WHITELISTED_SAFETY_RESEARCH
    disqualifiers = (
        (
            w.closed_loop_selection or w.used_as_reward_or_eval or w.improves_general_capabilities,
            "safety work used in an optimisation loop / improving capabilities",
        ),
        (
            w.activity == "alignment_eval" and w.demonstrates_ai_rnd_capability,
            "an alignment evaluation that demonstrates AI R&D capability is a capability evaluation",
        ),
        (
            w.activity == "company_security" and w.iterates_against_pentest,
            "iterating models against pen-test results is capabilities work",
        ),
        (
            w.activity == "model_organisms" and w.tests_new_algorithmic_ideas,
            "model-organism work testing new algorithmic ideas is capabilities work",
        ),
        (
            whitelisted and not w.public_plan_published,
            "whitelisted safety research without a public pre-registered project plan",
        ),
        (
            whitelisted and w.project_complete and not w.public_report_published,
            "completed whitelisted safety project without a public final report",
        ),
    )
    for hit, reason in disqualifiers:
        if hit:
            return _cap(reason)
    return Classification(
        WorkloadClass.NON_CAP_SAFETY_RND, reasons=(f"narrow safety activity: {w.activity}",)
    )


# --------------------------------------------------------------------------------------------------------
# Extension G: hardware-architecture R&D and autonomous EDA swarms (ARCHITECTURE.md §19)
# --------------------------------------------------------------------------------------------------------
# AI agents that design hardware (architecture exploration, RTL generation, place-and-route, verification
# loops run by agent swarms) improve the compute that improves AI: capabilities work by default, like
# accelerator_design. The only way out is an open-verification pre-registration, checked here in full.
HARDWARE_RND = frozenset({"hw_architecture_rnd", "autonomous_eda_swarm"})


@dataclass(frozen=True)
class OpenVerificationRegistration:
    """A public pre-registration that exempts hardware-architecture R&D / an autonomous EDA swarm from the
    capabilities default. Every condition is necessary: registered before the work started, covering the
    activity, plan and design artefacts (RTL, agent prompts and logs) public, the work run on
    verification-native hardware in bit-exact mode so an auditor can replay it, and - once complete - a public
    results report."""

    registration_id: str
    activities: frozenset[str]
    registered_at: int  # unix seconds
    plan_published: bool
    artifacts_open: bool
    bit_exact_replayable: bool
    report_published: bool = False


def _hardware_rnd(
    w: WorkloadDescriptor, registrations: Mapping[str, OpenVerificationRegistration]
) -> Classification:
    default = f"{w.activity}: hardware R&D / autonomous EDA is capabilities by default (PAI Supplement C)"
    reg = registrations.get(w.open_verification_id or "")
    if reg is None:
        return _cap(default + "; no open-verification registration")
    checks = (
        (w.activity in reg.activities, "the registration does not cover this activity"),
        (reg.registered_at <= w.started_at, "registered after the work started"),
        (reg.plan_published, "no public plan"),
        (reg.artifacts_open, "design artefacts not public"),
        (reg.bit_exact_replayable, "not replayable bit-exactly on verification-native hardware"),
        (not w.project_complete or reg.report_published, "completed without a public results report"),
        (
            not w.improves_general_capabilities and not w.feeds_training,
            "it improves or trains general models",
        ),
    )
    failed = [reason for ok, reason in checks if not ok]
    if failed:
        rejected = f"open-verification registration {reg.registration_id} rejected: {'; '.join(failed)}"
        return _cap(f"{default}; {rejected}")
    return Classification(
        WorkloadClass.NARROW_PRODUCT_DEV,
        reasons=(f"{w.activity} under open-verification registration {reg.registration_id}",),
    )


_HANDLERS: dict[str, Callable[[WorkloadDescriptor], Classification]] = {
    "idle": _idle,
    "external_inference": _external,
    "monitoring": _monitoring,
    "internal_inference": _internal,
    "rnd": _rnd,
}
