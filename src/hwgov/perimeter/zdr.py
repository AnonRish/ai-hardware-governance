"""Zero-data-retention (ZDR) pre-serve gate (PAI appendix A2 + Supplement C).

ZDR traffic leaves no transcript, so it cannot be audited after the fact. The rules applied *before* serving:

* external ZDR is benign only for customers that are **not** doing frontier-relevant AI R&D (KYC category;
  AI and data companies must use auditable non-ZDR inference) — otherwise the request is refused;
* a pre-serve classifier runs inside the isolation boundary on every ZDR request; if it flags
  capabilities-relevant use, Supplement C's rule applies: **refuse, or presumptively count the compute as
  capabilities** (``ZdrPolicy.on_flag``);
* **internal** ZDR (privileged legal / HR / infohazardous material) is always counted as capabilities;
* safeguard monitors running on ZDR traffic are logged and counted like their inputs.

Isolation: the gate never stores request content, digests or features — only per-category counters of
requests and tokens (the classifier sees the content transiently inside the enclave). ``retained_state``
returns everything the gate keeps so tests can check that nothing content-derived survives a request.

The classifier is pluggable (``Classifier`` protocol). ``FeatureRuleClassifier`` is a transparent reference
implementation over the controlled feature vocabulary produced by the serving stack's request analysers; it is
deliberately conservative (any listed feature flags the request).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol

from hwgov.annexc.schema import WorkloadClass
from hwgov.vcad.accounting import Bucket

CAPABILITIES_FEATURES = frozenset(
    {
        "ml_training_code",
        "training_data_generation",
        "rl_environment_design",
        "benchmark_construction",
        "model_weights_or_architecture",
        "accelerator_kernel_optimization",
        "ai_research_planning",
        "data_filtering_or_grading_for_training",
    }
)
FRONTIER_RND_KYC = frozenset({"ai_lab", "ai_data_company", "ai_rnd_contractor"})


class KycCategory(Enum):
    VERIFIED_NON_AI = "verified_non_ai"
    AI_LAB = "ai_lab"
    AI_DATA_COMPANY = "ai_data_company"
    AI_RND_CONTRACTOR = "ai_rnd_contractor"
    UNVERIFIED = "unverified"


@dataclass(frozen=True)
class ZdrRequest:
    customer: str
    kyc: KycCategory
    internal: bool
    tokens_in: int
    tokens_out: int
    features: frozenset[str] = frozenset()  # transient analyser output; never retained


class Classifier(Protocol):
    def flags_capabilities(self, request: ZdrRequest) -> bool: ...


@dataclass(frozen=True)
class FeatureRuleClassifier:
    vocabulary: frozenset[str] = CAPABILITIES_FEATURES

    def flags_capabilities(self, request: ZdrRequest) -> bool:
        return bool(request.features & self.vocabulary)


class Outcome(Enum):
    SERVE = "serve"
    SERVE_BILLED_AS_CAPABILITIES = "serve_billed_as_capabilities"
    REFUSE = "refuse"


class OnFlag(Enum):
    REFUSE = "refuse"
    BILL_AS_CAPABILITIES = "bill_as_capabilities"


@dataclass(frozen=True)
class ZdrPolicy:
    on_flag: OnFlag = OnFlag.REFUSE
    require_kyc: bool = True


@dataclass(frozen=True)
class ZdrDecision:
    outcome: Outcome
    workload_class: WorkloadClass | None
    bucket: Bucket | None
    reason: str


@dataclass
class _Counters:
    requests: int = 0
    tokens: int = 0


@dataclass
class ZdrGate:
    classifier: Classifier
    policy: ZdrPolicy = field(default_factory=ZdrPolicy)
    counters: dict[str, _Counters] = field(default_factory=dict)

    def _count(self, key: str, tokens: int) -> None:
        c = self.counters.setdefault(key, _Counters())
        c.requests += 1
        c.tokens += tokens

    def decide(self, request: ZdrRequest) -> ZdrDecision:
        tokens = request.tokens_in + request.tokens_out
        if request.tokens_in < 0 or request.tokens_out < 0:
            raise ValueError("token counts must be non-negative")
        if request.internal:
            decision = ZdrDecision(
                Outcome.SERVE_BILLED_AS_CAPABILITIES,
                WorkloadClass.CAPABILITIES_RND,
                Bucket.CAPABILITIES_RND,
                "internal ZDR inference is counted as capabilities",
            )
        elif request.kyc == KycCategory.UNVERIFIED and self.policy.require_kyc:
            decision = ZdrDecision(Outcome.REFUSE, None, None, "ZDR requires a KYC-verified customer")
        elif request.kyc.value in FRONTIER_RND_KYC:
            decision = ZdrDecision(
                Outcome.REFUSE, None, None, "AI / data companies must use auditable non-ZDR inference"
            )
        elif self.classifier.flags_capabilities(request):
            if self.policy.on_flag == OnFlag.REFUSE:
                decision = ZdrDecision(
                    Outcome.REFUSE, None, None, "pre-serve classifier flagged capabilities use"
                )
            else:
                decision = ZdrDecision(
                    Outcome.SERVE_BILLED_AS_CAPABILITIES,
                    WorkloadClass.CAPABILITIES_RND,
                    Bucket.CAPABILITIES_RND,
                    "flagged: presumptively counted as capabilities",
                )
        else:
            decision = ZdrDecision(
                Outcome.SERVE,
                WorkloadClass.EXTERNAL_INFERENCE,
                Bucket.SERVING_CUSTOMERS,
                "benign external ZDR inference",
            )
        self._count(decision.outcome.value, tokens if decision.outcome != Outcome.REFUSE else 0)
        return decision

    def retained_state(self) -> Mapping[str, tuple[int, int]]:
        """Everything the gate keeps: per-outcome request and token counters, nothing content-derived."""
        return {k: (v.requests, v.tokens) for k, v in sorted(self.counters.items())}


def serve(gate: ZdrGate, request: ZdrRequest, model: Callable[[ZdrRequest], int]) -> tuple[ZdrDecision, int]:
    """Run the gate, then the model only if allowed; returns the decision and tokens produced."""
    decision = gate.decide(request)
    if decision.outcome == Outcome.REFUSE:
        return decision, 0
    return decision, model(request)
