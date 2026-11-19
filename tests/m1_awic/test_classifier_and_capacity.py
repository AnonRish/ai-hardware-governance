"""CPU-TEE classifier authorizations, wire formats and the residual-capacity estimator."""

from __future__ import annotations

import math

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.awic.classifier_tee import ClassifierPolicy, CpuTeeClassifier, prompt_digest
from hwgov.awic.residual_capacity import (
    H100E_FLOPS,
    AcceleratorProfile,
    OffloadDemand,
    estimate,
    token_interface_gemm_bound,
)
from hwgov.awic.weights import load_reference
from hwgov.wire import (
    CTX_CLASSIFIER,
    VERDICT_DENIED,
    VERDICT_PERMITTED,
    ClassifierAuthorization,
    WireError,
    verify,
)

MODEL_ID = load_reference().digest()


def _classifier(seed: int = 1, policy: ClassifierPolicy | None = None) -> CpuTeeClassifier:
    key = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    return CpuTeeClassifier(key, policy or ClassifierPolicy(), MODEL_ID)


def test_permitted_batch_is_signed_and_parseable() -> None:
    clf = _classifier()
    auth, sig = clf.classify(7, [1, 2, 3])
    assert auth.verdict == VERDICT_PERMITTED
    assert verify(clf.public_key, CTX_CLASSIFIER, auth.body(), sig)
    parsed = ClassifierAuthorization.parse(auth.body())
    assert parsed == auth
    assert parsed.prompt_digest == prompt_digest([1, 2, 3]) and parsed.model_id == MODEL_ID


def test_denied_ngrams_and_length() -> None:
    clf = _classifier()
    assert clf.classify(0, [4, 13, 13, 4])[0].verdict == VERDICT_DENIED
    assert clf.classify(0, [0, 15, 0])[0].verdict == VERDICT_DENIED
    assert clf.classify(0, [1] * 9)[0].verdict == VERDICT_DENIED
    assert clf.classify(0, [13, 2, 13])[0].verdict == VERDICT_PERMITTED


def test_signature_does_not_transfer_between_batches_or_contexts() -> None:
    clf = _classifier()
    auth, sig = clf.classify(1, [5, 6])
    other = ClassifierAuthorization(
        auth.model_id, 2, auth.n_tokens, auth.prompt_digest, auth.verdict, auth.tee_measurement
    )
    assert not verify(clf.public_key, CTX_CLASSIFIER, other.body(), sig)  # counter is bound
    assert not verify(clf.public_key, b"FLEXHEG-HEARTBEAT-v1", auth.body(), sig)  # domain separation
    assert not verify(_classifier(seed=2).public_key, CTX_CLASSIFIER, auth.body(), sig)  # key is bound


def test_measurement_tracks_policy() -> None:
    a = _classifier().measurement
    b = _classifier(policy=ClassifierPolicy(denied_ngrams=((13, 13),))).measurement
    assert a != b and len(a) == 32


def test_wire_rejects_malformed_bodies() -> None:
    auth, _ = _classifier().classify(0, [1])
    with pytest.raises(WireError):
        ClassifierAuthorization.parse(auth.body()[:-1])
    with pytest.raises(WireError):
        ClassifierAuthorization.parse(b"XXXX" + auth.body()[4:])


def test_token_interface_bound_reproduces_hardwired_pause_footnote_39() -> None:
    flops = token_interface_gemm_bound(1e9, 1e6)
    assert flops == pytest.approx(12.17e9, rel=1e-3)  # "no more than 12 GFLOP/s"
    assert H100E_FLOPS / flops > 80_000  # "more than 80,000 such machines to match a single H100"


def _awic_profile(**overrides: object) -> AcceleratorProfile:
    base: dict[str, object] = {
        "name": "awic-toy",
        "inference_h100e": 1.0e-3,
        "context_len": 8,
        "token_rate": 1.2e5,
        "forward_flops": 1.0e8,
        "data_egress_bits_per_s": 4 * 1.2e5,
    }
    base.update(overrides)
    return AcceleratorProfile(**base)  # type: ignore[arg-type]


def test_authenticated_awic_has_negligible_residual_capacity() -> None:
    report = estimate(_awic_profile(), OffloadDemand(d_model=8, n_layers=1, train_tokens_per_s=1e5))
    assert report.zeroth_order_flops == 0.0
    assert report.exposed_gemm_flops == 0.0
    assert not report.offload_feasible and report.offload_shortfall > 1.0
    assert report.within_cap, report.flags


def test_unauthenticated_reloadable_weights_are_flagged_for_zeroth_order_training() -> None:
    report = estimate(
        _awic_profile(weights_authenticated=False, weight_reload_s=1e-3),
        OffloadDemand(d_model=8, n_layers=1),
    )
    assert report.zeroth_order_flops > 0
    assert any("zeroth-order" in flag for flag in report.flags)


def test_failed_audit_and_wide_egress_are_flagged() -> None:
    report = estimate(
        _awic_profile(
            audit_r1_r2_pass=False, exposed_gemm_flops=0.3 * H100E_FLOPS * 1e-3, data_egress_bits_per_s=1e12
        ),
        OffloadDemand(d_model=8, n_layers=1),
    )
    assert any("audit" in f for f in report.flags)
    assert report.offload_feasible
    assert not report.within_cap and report.phi > 1e-4


def test_frontier_scale_example_matches_section_6_4_4() -> None:
    # A fleet at phi = 1e-4 has 100 GFLOP/s of laundering capacity per H100e (HP §6.4.4).
    assert pytest.approx(98.9e9) == 1e-4 * H100E_FLOPS
    assert math.isinf(estimate(_awic_profile(inference_h100e=0), OffloadDemand(8, 1)).phi)


def test_policy_encoding_is_injective() -> None:
    # RT-13 regression: these two policies collided under the former '|'-joined encoding.
    a = ClassifierPolicy(version="v|8", denied_ngrams=(), max_tokens=1)
    b = ClassifierPolicy(version="v", denied_ngrams=((1,),), max_tokens=8)
    assert a.canonical() != b.canonical()
    assert a.permits([1]) != b.permits([1])  # and they really are different policies
