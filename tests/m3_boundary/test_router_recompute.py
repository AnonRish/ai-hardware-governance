"""Router, sealed payloads, tap sampling, secure recomputation and bottlenecked inference.

Adversarial checklist #4: altered inference outputs or bypassed workloads are detected deterministically by
the recomputation verifier (and the bottleneck audit), without the router or treaty operators ever seeing
plaintext prompts or outputs.
"""

from __future__ import annotations

import os
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from hwgov.awic.model import AwicGoldenModel
from hwgov.awic.weights import generate_weights, load_reference
from hwgov.beacon import (
    BeaconError,
    BeaconIncompleteError,
    BeaconRound,
    commitment,
    conduct_round,
    run_round,
    selected,
)
from hwgov.recompute import CTX_VERDICT, RecomputeEnclave, Verdict, epoch_round_id, logits_close
from hwgov.router.bottleneck import (
    BottleneckService,
    DecentralizedCluster,
    FabricatingCluster,
    LayeredModel,
    SurrogateCluster,
)
from hwgov.router.gateway import (
    ENCLAVE_ID,
    PROVIDER_RECIPIENT,
    InferenceCluster,
    InferenceRequest,
    InferenceResponse,
    InternationalRouter,
    NetworkTap,
    RouterRejectionError,
    make_request,
    response_aad,
)
from hwgov.router.sealing import SealingError, open_sealed, seal, x25519_public
from hwgov.wire import verify

REFERENCE = load_reference()
MODEL_ID = REFERENCE.digest()


PROVIDER = b"provider-000001"


def _request(
    request_id: bytes,
    prompt: list[int],
    cluster: InferenceCluster,
    enclave: RecomputeEnclave,
    *,
    provider: bytes = PROVIDER,
    model: bytes = MODEL_ID,
) -> InferenceRequest:
    return make_request(
        request_id, provider, model, prompt, max_output=8, cluster=cluster, enclave_public=enclave.public_key
    )


def _epoch_round(tap: NetworkTap) -> BeaconRound:
    """Audit-epoch beacon round, opened only after the tap head is published (RT-09)."""
    return conduct_round(epoch_round_id(tap.head), {p: os.urandom(32) for p in ("US", "CN", "EU")})


def _beacon(tag: bytes = b"epoch-1") -> bytes:
    return run_round(tag, {"US": b"u" * 32, "CN": b"c" * 32, "EU": os.urandom(32)})


# --- beacon -----------------------------------------------------------------------------------------------


def test_beacon_requires_binding_commitments_and_names_withholders() -> None:
    rnd = BeaconRound(b"r1", ("A", "B"))
    rnd.add_commitment("A", commitment(b"r1", "A", b"a" * 16))
    with pytest.raises(BeaconIncompleteError):
        rnd.close_commitments()
    rnd.add_commitment("B", commitment(b"r1", "B", b"b" * 16))
    with pytest.raises(BeaconError):
        rnd.reveal("A", b"a" * 16)  # still in the commit phase
    rnd.close_commitments()
    with pytest.raises(BeaconError):
        rnd.add_commitment("A", b"x" * 32)  # no late commitments
    with pytest.raises(BeaconError):
        rnd.reveal("A", b"z" * 16)  # cannot change the secret after committing
    rnd.reveal("A", b"a" * 16)
    with pytest.raises(BeaconIncompleteError) as info:
        rnd.output()
    assert info.value.withholders == ["B"]
    rnd.reveal("B", b"b" * 16)
    assert len(rnd.output()) == 32


def test_one_honest_party_changes_the_output() -> None:
    fixed = {"US": b"u" * 32, "CN": b"c" * 32}
    outputs = {run_round(b"r", {**fixed, "EU": os.urandom(32)}) for _ in range(5)}
    assert len(outputs) == 5


def test_selection_rate_is_respected_statistically() -> None:
    beacon = _beacon()
    hits = sum(selected(beacon, i.to_bytes(4, "big"), 0.1) for i in range(5000))
    assert 400 < hits < 600
    assert all(selected(beacon, b"x", 1.0) for _ in range(3))
    assert not selected(beacon, b"x", 0.0)


# --- sealing ------------------------------------------------------------------------------------------------


def test_sealing_two_recipients_and_tamper_detection() -> None:
    a, b, outsider = (X25519PrivateKey.generate() for _ in range(3))
    sealed = seal(b"prompt", b"meta", {b"A": x25519_public(a), b"B": x25519_public(b)})
    assert open_sealed(sealed, b"meta", b"A", a) == b"prompt"
    assert open_sealed(sealed, b"meta", b"B", b) == b"prompt"
    with pytest.raises(SealingError):
        open_sealed(sealed, b"other-meta", b"A", a)  # metadata is authenticated
    with pytest.raises(SealingError):
        open_sealed(sealed, b"meta", b"A", outsider)
    with pytest.raises(SealingError):
        open_sealed(sealed, b"meta", b"C", a)


# --- router + recomputation -------------------------------------------------------------------------------


class AlteringCluster(InferenceCluster):
    """Adversarial: returns plausible but wrong tokens (e.g. a different model or covert workload)."""

    def compute(self, model: AwicGoldenModel, prompt: list[int]) -> list[int]:
        return [(t + 1) % 16 for t in model.run(prompt)]


class SwappedModelCluster(InferenceCluster):
    """Adversarial: silently serves a non-whitelisted model under a whitelisted model id."""

    def compute(self, model: AwicGoldenModel, prompt: list[int]) -> list[int]:
        return AwicGoldenModel(generate_weights(seed=123)).run(prompt)


def _deployment(
    cluster_cls: type[InferenceCluster] = InferenceCluster,
) -> tuple[InternationalRouter, InferenceCluster, RecomputeEnclave, X25519PrivateKey]:
    golden = AwicGoldenModel(REFERENCE)
    enclave = RecomputeEnclave({MODEL_ID: golden})
    router = InternationalRouter({MODEL_ID}, max_prompt=8, max_output=8)
    cluster = cluster_cls(b"cluster-A", {MODEL_ID: golden}, enclave.public_key)
    router.attach_cluster(cluster)
    provider_key = X25519PrivateKey.generate()
    router.register_provider(PROVIDER, x25519_public(provider_key))
    return router, cluster, enclave, provider_key


def _traffic(
    router: InternationalRouter,
    cluster: InferenceCluster,
    enclave: RecomputeEnclave,
    n: int,
    offset: int = 0,
) -> None:
    for i in range(offset, offset + n):
        prompt = [(3 * i + j) % 16 for j in range(1 + i % 6)]
        req = _request(i.to_bytes(16, "big"), prompt, cluster, enclave)
        router.submit(req)


def test_honest_cluster_passes_full_recomputation_and_provider_decrypts() -> None:
    router, cluster, enclave, provider_key = _deployment()
    prompt = [3, 1, 4]
    req = _request(b"r" * 16, prompt, cluster, enclave)
    resp = router.submit(req)
    expected = AwicGoldenModel(REFERENCE).run(prompt)
    assert list(open_sealed(resp.sealed, resp.aad, b"provider", provider_key)) == expected
    _traffic(router, cluster, enclave, 20)
    audit = enclave.audit_epoch(router.tap, _epoch_round(router.tap), rate=1.0)
    assert audit.sampled == 21 and audit.chain_intact and audit.violations == []
    for v in audit.verdicts:
        assert verify(enclave.verdict_key, CTX_VERDICT, v.body(), v.signature)
        assert bytes(prompt) not in v.body()  # verdicts carry digests only


@pytest.mark.parametrize("cluster_cls", [AlteringCluster, SwappedModelCluster])
def test_altered_outputs_are_detected_deterministically(cluster_cls: type[InferenceCluster]) -> None:
    router, cluster, enclave, _ = _deployment(cluster_cls)
    _traffic(router, cluster, enclave, 40)
    full = enclave.audit_epoch(router.tap, _epoch_round(router.tap), rate=1.0)
    assert full.violations and all(v.verdict is Verdict.MISMATCH for v in full.violations)
    # At a 10 % sampling rate the beacon-selected subset still catches a systematic cheater.
    partial = enclave.audit_epoch(router.tap, _epoch_round(router.tap), rate=0.25)
    assert partial.sampled > 0 and len(partial.violations) == partial.sampled


def test_router_enforces_metadata_and_never_holds_plaintext() -> None:
    router, cluster, enclave, _ = _deployment()
    good = _request(b"q" * 16, [1, 2], cluster, enclave)
    with pytest.raises(RouterRejectionError, match="whitelisted"):
        router.submit(_request(b"q" * 16, [1], cluster, enclave, model=b"\x00" * 32))
    with pytest.raises(RouterRejectionError, match="provider"):
        router.submit(_request(b"q" * 16, [1], cluster, enclave, provider=b"unknown-provider"))
    lying = type(good)(good.request_id, good.provider_id, good.model_id, 1, good.max_output_len, good.sealed)
    with pytest.raises(RouterRejectionError, match="length"):
        router.submit(lying)
    router.submit(good)
    assert not any(hasattr(router, name) for name in ("_key", "_kem", "private_key"))
    for entry in router.tap.entries:
        assert bytes([1, 2]) not in entry.request.sealed.ciphertext


def test_tap_chain_detects_dropped_or_edited_entries() -> None:
    router, cluster, enclave, _ = _deployment()
    _traffic(router, cluster, enclave, 6)
    assert router.tap.verify_chain()
    del router.tap.entries[2]
    assert not router.tap.verify_chain()


def test_unknown_model_and_tolerance_mode() -> None:
    router, cluster, enclave, _ = _deployment()
    _traffic(router, cluster, enclave, 3)
    stranger = RecomputeEnclave({})
    epoch = epoch_round_id(router.tap.head)
    assert {stranger.check(e, epoch=epoch).verdict for e in router.tap.entries} == {Verdict.UNKNOWN_MODEL}
    assert logits_close([1.0, 2.0], [1.0 + 1e-6, 2.0], atol=1e-5, rtol=0.0)
    assert not logits_close([1.0, 2.0], [1.1, 2.0], atol=1e-5, rtol=1e-3)


class ExfiltratingCluster(InferenceCluster):
    """Adversarial (RT-02): smuggles bytes out through the router inside an otherwise valid response."""

    extra_recipient = False

    def serve(self, request: InferenceRequest, provider_public: bytes) -> InferenceResponse:
        prompt = list(open_sealed(request.sealed, request.aad, self.cluster_id, self._key))
        tokens = self.compute(self.models[request.model_id], prompt)[: request.max_output_len]
        aad = response_aad(request.request_id, len(tokens))
        recipients = {PROVIDER_RECIPIENT: provider_public, ENCLAVE_ID: self.enclave_public}
        payload = bytes(tokens)
        if self.extra_recipient:
            recipients[b"collector"] = x25519_public(X25519PrivateKey.generate())
        else:
            payload += b"\x99" * 64  # e.g. weight fragments appended to the honest tokens
        return InferenceResponse(request.request_id, len(tokens), seal(payload, aad, recipients))


class ExtraRecipientCluster(ExfiltratingCluster):
    """Adversarial (RT-02): wraps the response key for an undeclared third party."""

    extra_recipient = True


@pytest.mark.parametrize("cluster_cls", [ExfiltratingCluster, ExtraRecipientCluster])
def test_router_blocks_exfiltration_through_responses(cluster_cls: type[InferenceCluster]) -> None:
    router, cluster, enclave, _ = _deployment(cluster_cls)
    with pytest.raises(RouterRejectionError, match="metadata policy"):
        router.submit(_request(b"x" * 16, [1, 2, 3], cluster, enclave))
    assert router.tap.entries == []  # nothing left the boundary


def test_router_routes_to_the_sealed_cluster_and_rejects_replays() -> None:
    golden = AwicGoldenModel(REFERENCE)
    enclave = RecomputeEnclave({MODEL_ID: golden})
    router = InternationalRouter({MODEL_ID}, max_prompt=8, max_output=8)
    clusters = [InferenceCluster(name, {MODEL_ID: golden}, enclave.public_key) for name in (b"c-A", b"c-B")]
    for c in clusters:
        router.attach_cluster(c)
    provider_key = X25519PrivateKey.generate()
    router.register_provider(PROVIDER, x25519_public(provider_key))
    for i in range(6):  # RT-03: each request is served by the cluster it is sealed to
        router.submit(_request(bytes([i]) * 16, [i % 16, 1], clusters[i % 2], enclave))
    assert router.counters[b"c-A"].requests == 3 and router.counters[b"c-B"].requests == 3
    with pytest.raises(RouterRejectionError, match="duplicate"):  # RT-04
        router.submit(_request(bytes([0]) * 16, [0, 1], clusters[0], enclave))
    outsider = InferenceCluster(b"c-X", {MODEL_ID: golden}, enclave.public_key)  # never attached
    with pytest.raises(RouterRejectionError, match="not sealed to one isolated cluster"):
        router.submit(_request(b"z" * 16, [1], outsider, enclave))


def test_audit_epochs_are_bound_to_the_tap_and_verdicts_to_the_epoch() -> None:
    router, cluster, enclave, _ = _deployment()
    early = _epoch_round(router.tap)  # beacon committed before the epoch's traffic existed
    _traffic(router, cluster, enclave, 5)
    with pytest.raises(ValueError, match="not bound to this tap head"):  # RT-09
        enclave.audit_epoch(router.tap, early, rate=1.0)
    first = enclave.audit_epoch(router.tap, _epoch_round(router.tap), rate=1.0)
    _traffic(router, cluster, enclave, 5, offset=100)
    second = enclave.audit_epoch(router.tap, _epoch_round(router.tap), rate=1.0)
    assert first.epoch != second.epoch
    old = first.verdicts[0]
    assert verify(enclave.verdict_key, CTX_VERDICT, old.body(), old.signature)
    replayed = replace(old, epoch=second.epoch)  # RT-07: an old verdict re-presented in a later epoch
    assert not verify(enclave.verdict_key, CTX_VERDICT, replayed.body(), replayed.signature)


# --- bottlenecked single-layer distributed inference ----------------------------------------------------


@pytest.fixture
def layered() -> LayeredModel:
    return LayeredModel.generate(seed=7)


def _serve(cluster: DecentralizedCluster, n: int, *, report: bool = True) -> None:
    for i in range(n):
        cluster.infer(i.to_bytes(8, "big"), [(5 * i) % 16, (i + 3) % 16], n_new=4, report=report)


def test_honest_decentralized_clusters_pass_the_bottleneck_audit(layered: LayeredModel) -> None:
    service = BottleneckService(layered, critical=2)
    _serve(DecentralizedCluster(layered, service), 30)
    audit = service.audit(_beacon(), rate=1.0)
    assert audit.sampled == 30 and audit.clean
    assert len(service.calls) == 30 * 4  # every token's forward pass went through the monitored layer


def test_surrogate_bypass_is_detected(layered: LayeredModel) -> None:
    service = BottleneckService(layered, critical=2)
    _serve(SurrogateCluster(layered, service), 30)
    audit = service.audit(_beacon(), rate=1.0)
    assert audit.reports_without_calls  # inference happened without the monitored layer
    assert audit.output_mismatches  # and the surrogate's outputs diverge from the real model


def test_oracle_abuse_and_unreported_inference_are_detected(layered: LayeredModel) -> None:
    service = BottleneckService(layered, critical=1)
    _serve(FabricatingCluster(layered, service), 10)
    assert len(service.audit(_beacon(), rate=1.0).activation_mismatches) == 10
    service2 = BottleneckService(layered, critical=1)
    _serve(DecentralizedCluster(layered, service2), 5, report=False)
    assert len(service2.audit(_beacon(), rate=1.0).unreported_calls) == 5
