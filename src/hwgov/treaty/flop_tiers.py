"""MIRI26 training-compute tiers with exact integer arithmetic (Art. II.4, II.7-II.10, IV).

* II.4 — FLOP are counted as FP16-equivalent operations or the operations in the format actually used,
  whichever is higher.
* II.8 Strict Threshold 10^24 FLOP (any training above it is prohibited), II.9 Strict Post-training Threshold
  10^23 FLOP (post-training above it is prohibited), II.10 Monitored Threshold 10^22 FLOP.
* II.7 — any training of an AI created before the Agreement entered into force counts as post-training.
* IV.2 — a run above the Monitored Threshold must be reported before it starts with all training code, all
  training data and a FLOP estimate, and needs written approval from inspectors representing the U.S. and the
  PRC who are physically present; they verify the code uses only Whitelist techniques (IV.5).

Python ``int`` is arbitrary precision, so nothing here can overflow; the Rust firmware mirrors the same logic
in ``u128`` (``flexheg_fw::flops``) and the golden vectors cross-check both at and around 10^24.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum

MONITORED_THRESHOLD = 10**22
STRICT_POST_TRAINING_THRESHOLD = 10**23
STRICT_THRESHOLD = 10**24
REQUIRED_INSPECTOR_PARTIES = frozenset({"US", "PRC"})


class FlopTier(Enum):
    UNMONITORED = "unmonitored"
    MONITORED = "monitored"
    PROHIBITED_POST_TRAINING = "prohibited_post_training"
    PROHIBITED = "prohibited"


def counted_flop(fp16_equivalent: int, native_ops: int) -> int:
    """II.4: the higher of the FP16-equivalent and the native operation count."""
    if fp16_equivalent < 0 or native_ops < 0:
        raise ValueError("operation counts are non-negative")
    return max(fp16_equivalent, native_ops)


def classify_flop(flop: int, *, post_training: bool) -> FlopTier:
    """Thresholds are exclusive ("above the threshold")."""
    if isinstance(flop, bool) or flop < 0:
        raise ValueError("FLOP must be a non-negative integer")
    if flop > STRICT_THRESHOLD:
        return FlopTier.PROHIBITED
    if post_training and flop > STRICT_POST_TRAINING_THRESHOLD:
        return FlopTier.PROHIBITED_POST_TRAINING
    if flop > MONITORED_THRESHOLD:
        return FlopTier.MONITORED
    return FlopTier.UNMONITORED


def flop_from_cycles(cycles: int, flop_per_cycle: int) -> int:
    return cycles * flop_per_cycle


@dataclass(frozen=True)
class RunDeclaration:
    """A training-run report to the Coalition Technical Body (Art. IV.2(a))."""

    run_id: str
    planned_fp16_flop: int
    planned_native_ops: int
    base_model_predates_agreement: bool
    is_fine_tune_of_existing_model: bool
    code_commitment: bytes | None
    data_commitment: bytes | None
    declared_before_start: bool

    @property
    def post_training(self) -> bool:
        return self.is_fine_tune_of_existing_model or self.base_model_predates_agreement

    @property
    def flop(self) -> int:
        return counted_flop(self.planned_fp16_flop, self.planned_native_ops)


@dataclass(frozen=True)
class InspectorApproval:
    party: str
    run_id: str
    written: bool
    physically_present: bool
    whitelist_verified: bool


@dataclass(frozen=True)
class TierDecision:
    tier: FlopTier
    allowed: bool
    reasons: tuple[str, ...] = field(default_factory=tuple)


def evaluate_run(
    declaration: RunDeclaration,
    approvals: Iterable[InspectorApproval],
    *,
    whitelist_passed: bool,
) -> TierDecision:
    """Decide whether a declared run may proceed under Art. IV."""
    tier = classify_flop(declaration.flop, post_training=declaration.post_training)
    if tier in (FlopTier.PROHIBITED, FlopTier.PROHIBITED_POST_TRAINING):
        return TierDecision(tier, False, (f"Art. IV.1: {tier.value} ({declaration.flop} FLOP)",))
    if tier == FlopTier.UNMONITORED:
        return TierDecision(tier, True, ("Art. IV.3: below the Monitored Threshold",))
    reasons: list[str] = []
    if not declaration.declared_before_start:
        reasons.append("IV.2: not reported before initiation")
    if declaration.code_commitment is None or declaration.data_commitment is None:
        reasons.append("IV.2(a): all training code and data must be provided")
    valid = {
        a.party
        for a in approvals
        if a.run_id == declaration.run_id and a.written and a.physically_present and a.whitelist_verified
    }
    missing = sorted(REQUIRED_INSPECTOR_PARTIES - valid)
    if missing:
        reasons.append(f"IV.2(b): missing written on-site approval from {missing}")
    if not whitelist_passed:
        reasons.append("IV.5: training code uses techniques outside the AI Technique Whitelist")
    return TierDecision(tier, not reasons, tuple(reasons))
