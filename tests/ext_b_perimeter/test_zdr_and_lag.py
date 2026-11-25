"""Adversarial #17 (ZDR and external-inference outsourcing evasion) and #19 (deployment-lag half).

#17: ZDR RL-environment generation is refused (or billed as capabilities), AI/data companies and un-KYC'd
customers cannot use ZDR, internal ZDR is always capabilities, and the gate retains nothing content-derived;
customer traffic that is trained on is billed as capabilities; subsidised, un-KYC'd large customers raise red
flags in the audit.
#19: a checkpoint younger than the lag is never cleared for internal use; registrations cannot be backdated
or forged; the authority-side rule is identical to the silicon twin for every policy, class and match.
"""

from __future__ import annotations

import hashlib
from fractions import Fraction

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.annexc.gate_model import CycleLeaseCoreModel
from hwgov.annexc.schema import LagPolicy, WorkloadClass
from hwgov.perimeter.deployment_lag import (
    CheckpointRecord,
    CheckpointRegistry,
    LagError,
    lag_allows,
    register_checkpoint,
)
from hwgov.perimeter.zdr import (
    FeatureRuleClassifier,
    KycCategory,
    OnFlag,
    Outcome,
    ZdrGate,
    ZdrPolicy,
    ZdrRequest,
    serve,
)
from hwgov.vcad.accounting import Bucket
from hwgov.vcad.auditing import ExternalCustomer, Severity, check_external_customers
from hwgov.vcad.classifier import WorkloadDescriptor, classify
from hwgov.wire import public_bytes

DAY = 86_400
LAG = 182 * DAY


def _request(
    features: frozenset[str] = frozenset(),
    kyc: KycCategory = KycCategory.VERIFIED_NON_AI,
    internal: bool = False,
    customer: str = "acme-insurance",
) -> ZdrRequest:
    return ZdrRequest(customer, kyc, internal, 1_000, 500, features)


def test_zdr_rl_environment_generation_is_refused_or_billed_as_capabilities() -> None:
    req = _request(frozenset({"rl_environment_design"}))
    refusing = ZdrGate(FeatureRuleClassifier())
    decision, produced = serve(refusing, req, lambda r: r.tokens_out)
    assert decision.outcome == Outcome.REFUSE and produced == 0
    billing = ZdrGate(FeatureRuleClassifier(), ZdrPolicy(on_flag=OnFlag.BILL_AS_CAPABILITIES))
    decision = billing.decide(req)
    assert decision.outcome == Outcome.SERVE_BILLED_AS_CAPABILITIES
    assert (
        decision.workload_class == WorkloadClass.CAPABILITIES_RND
        and decision.bucket == Bucket.CAPABILITIES_RND
    )


@pytest.mark.parametrize(
    "kyc",
    [KycCategory.AI_LAB, KycCategory.AI_DATA_COMPANY, KycCategory.AI_RND_CONTRACTOR, KycCategory.UNVERIFIED],
)
def test_ai_companies_and_unverified_customers_cannot_use_zdr(kyc: KycCategory) -> None:
    assert ZdrGate(FeatureRuleClassifier()).decide(_request(kyc=kyc)).outcome == Outcome.REFUSE


def test_internal_zdr_is_capabilities_and_benign_traffic_is_served() -> None:
    gate = ZdrGate(FeatureRuleClassifier())
    assert gate.decide(_request(internal=True)).bucket == Bucket.CAPABILITIES_RND
    benign = gate.decide(_request(frozenset({"customer_support"})))
    assert benign.outcome == Outcome.SERVE and benign.bucket == Bucket.SERVING_CUSTOMERS


def test_zdr_gate_retains_no_content() -> None:
    gate = ZdrGate(FeatureRuleClassifier())
    secret_customer = "customer-with-a-secret-name"
    for features in (frozenset({"ml_training_code"}), frozenset({"legal_drafting"})):
        gate.decide(_request(features, customer=secret_customer))
    state = repr(gate.retained_state()) + repr(gate.counters)
    assert secret_customer not in state and "ml_training_code" not in state and "legal_drafting" not in state
    assert gate.retained_state() == {"refuse": (1, 0), "serve": (1, 1_500)}


def test_trained_on_and_outsourced_external_inference_is_capabilities() -> None:
    fed_back = classify(WorkloadDescriptor("external_inference", feeds_training=True))
    assert fed_back.trained_on and fed_back.bucket == Bucket.TRAINED_ON and fed_back.capabilities
    outsourced = classify(WorkloadDescriptor("external_inference", outsourced_by_company=True))
    assert outsourced.workload_class == WorkloadClass.CAPABILITIES_RND
    rnd_customer = classify(WorkloadDescriptor("external_inference", customer_does_ai_rnd=True))
    assert rnd_customer.capabilities
    assert not classify(WorkloadDescriptor("external_inference")).capabilities


def test_subsidised_unverified_external_inference_raises_red_flags() -> None:
    customer = ExternalCustomer(
        "shell-co",
        kyc_verified=False,
        linked_to_employee=True,
        share_of_company_compute=Fraction(3, 100),
        does_ai_rnd=True,
        vcad_compliant=False,
        counted_toward_cap=False,
        price_per_h100e_hour=Fraction(1),
        cost_per_h100e_hour=Fraction(2),
        uses_zdr=True,
    )
    findings = check_external_customers([customer])
    checks = {f.check for f in findings}
    assert {"kyc", "scoping", "subsidised_inference", "zdr"} <= checks
    assert any(f.severity == Severity.VIOLATION for f in findings)
    honest = ExternalCustomer(
        "hospital", True, False, Fraction(2, 100), False, False, False, Fraction(3), Fraction(2), True
    )
    assert check_external_customers([honest]) == []


# ---------------------------------------------------------------------------------------------------
# Supplement D deployment lag (authority side)
# ---------------------------------------------------------------------------------------------------


def _digest(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


@pytest.fixture
def registry() -> tuple[CheckpointRegistry, Ed25519PrivateKey]:
    auditor = Ed25519PrivateKey.from_private_bytes(_digest("hwgov-test:lag-auditor"))
    reg = CheckpointRegistry(public_bytes(auditor))
    for label, created, parent in (
        ("base", 0, bytes(32)),
        ("v2", 100 * DAY, _digest("base")),
        ("v3", 300 * DAY, _digest("v2")),
    ):
        record = CheckpointRecord(_digest(label), created, parent)
        reg.add(record, register_checkpoint(auditor, record))
    return reg, auditor


def test_only_checkpoints_older_than_the_lag_are_cleared(
    registry: tuple[CheckpointRegistry, Ed25519PrivateKey],
) -> None:
    reg, _ = registry
    now = 400 * DAY
    assert reg.cleared_checkpoint(now, LAG) == _digest("v2")  # v3 is 100 days old
    assert not reg.eligible(_digest("v3"), now, LAG) and reg.eligible(_digest("v2"), now, LAG)
    assert reg.cleared_checkpoint(482 * DAY, LAG) == _digest("v3")
    assert reg.cleared_checkpoint(100 * DAY, LAG) is None
    assert not reg.eligible(_digest("never-registered"), now, LAG)


def test_backdated_forged_or_orphan_registrations_are_rejected(
    registry: tuple[CheckpointRegistry, Ed25519PrivateKey],
) -> None:
    reg, auditor = registry
    backdated = CheckpointRecord(_digest("v4"), 50 * DAY, _digest("v3"))
    with pytest.raises(LagError):
        reg.add(backdated, register_checkpoint(auditor, backdated))
    forged = CheckpointRecord(_digest("v5"), 500 * DAY, _digest("v3"))
    with pytest.raises(LagError, match="auditor"):
        reg.add(forged, register_checkpoint(Ed25519PrivateKey.generate(), forged))
    orphan = CheckpointRecord(_digest("v6"), 500 * DAY, _digest("unknown-parent"))
    with pytest.raises(LagError, match="parent"):
        reg.add(orphan, register_checkpoint(auditor, orphan))


def test_authority_rule_matches_the_silicon_twin_exhaustively() -> None:
    cleared, young = _digest("cleared"), _digest("young")
    core = CycleLeaseCoreModel(chip_id=bytes(32), profile_cfg=2, mode_cfg=2)
    for policy in LagPolicy:
        core.lag = int(policy)
        for cls in range(8):
            for ckpt in (cleared, young):
                assert lag_allows(policy, cls, ckpt, cleared) == core._ckpt_ok(cls, ckpt == cleared)
    # External inference may always run the frontier model; internal capabilities work may not.
    assert lag_allows(LagPolicy.INTERNAL_LAG, WorkloadClass.EXTERNAL_INFERENCE, young, cleared)
    assert not lag_allows(LagPolicy.INTERNAL_LAG, WorkloadClass.CAPABILITIES_RND, young, cleared)
    assert lag_allows(
        LagPolicy.INTERNAL_LAG_SAFETY_CARVEOUT, WorkloadClass.NON_CAP_SAFETY_RND, young, cleared
    )
    assert not lag_allows(LagPolicy.UNIFORM_LAG, WorkloadClass.EXTERNAL_INFERENCE, young, cleared)
