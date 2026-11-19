"""Internationally operated router + network tap in front of physically isolated inference clusters.

HP §3.3.3: inference providers submit "a choice of model, metadata such as prompt length, and an encrypted
model input"; all traffic "pass[es] through an internationally-operated router machine to small, physically
isolated clusters"; "router traffic could be randomly sampled and sent to a secure recomputation server".
A40 fn. 28: "simple network taps that redirect all inbound and outbound traffic ... to a recomputation
server". Here:

* the router sees and enforces metadata (whitelisted model hash, length bounds, registered provider) but
  never holds a decryption key — payloads are sealed to the cluster and to the recomputation enclave only;
* the tap mirrors every (request, response) ciphertext pair into an append-only hash chain *before* the
  epoch's sampling beacon exists, so which pairs get recomputed cannot be known or steered while serving;
* each request is routed to the one isolated cluster it is sealed to, and both payloads must have exactly
  the declared length and recipient set (no padding, no extra recipient: closes response-side
  exfiltration through the router); request ids are single-use;
* per-cluster traffic counters feed the power/traffic reconciliation in ``hwgov.telemetry``.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from hwgov.awic.model import AwicGoldenModel
from hwgov.beacon import selected
from hwgov.router.sealing import SealedPayload, open_sealed, seal, x25519_public

ENCLAVE_ID = b"recompute-enclave"
PROVIDER_RECIPIENT = b"provider"
AEAD_TAG_BYTES = 16
WRAPPED_KEY_BYTES = 32 + AEAD_TAG_BYTES


def payload_conforms(sealed: SealedPayload, plaintext_len: int, recipients: set[bytes]) -> bool:
    """Exact shape of a sealed payload: ciphertext = declared length + AEAD tag; one content-key wrap for
    each expected recipient and no other; fixed-size nonces, ephemeral key and wraps. The router cannot read
    payloads, but it can refuse every payload whose shape could carry more than the declared data."""
    ids = [rid for rid, _, _ in sealed.wrapped]
    return (
        len(sealed.ephemeral_pub) == 32
        and len(sealed.nonce) == 12
        and len(sealed.ciphertext) == plaintext_len + AEAD_TAG_BYTES
        and len(ids) == len(set(ids))
        and set(ids) == recipients
        and all(len(n) == 12 and len(k) == WRAPPED_KEY_BYTES for _, n, k in sealed.wrapped)
    )


class RouterRejectionError(ValueError):
    """The router refused a request (policy violation)."""


def request_aad(
    request_id: bytes, provider_id: bytes, model_id: bytes, prompt_len: int, max_output: int
) -> bytes:
    return request_id + provider_id + model_id + struct.pack(">HH", prompt_len, max_output)


def response_aad(request_id: bytes, output_len: int) -> bytes:
    return request_id + struct.pack(">H", output_len)


@dataclass(frozen=True)
class InferenceRequest:
    request_id: bytes  # 16 bytes
    provider_id: bytes  # 16 bytes
    model_id: bytes  # 32 bytes (weight-image hash)
    prompt_len: int
    max_output_len: int
    sealed: SealedPayload

    @property
    def aad(self) -> bytes:
        return request_aad(
            self.request_id, self.provider_id, self.model_id, self.prompt_len, self.max_output_len
        )

    def to_bytes(self) -> bytes:
        return self.aad + self.sealed.to_bytes()


@dataclass(frozen=True)
class InferenceResponse:
    request_id: bytes
    output_len: int
    sealed: SealedPayload

    @property
    def aad(self) -> bytes:
        return response_aad(self.request_id, self.output_len)

    def to_bytes(self) -> bytes:
        return self.aad + self.sealed.to_bytes()


class InferenceCluster:
    """A physically isolated inference cluster reachable only through the router."""

    def __init__(
        self, cluster_id: bytes, models: dict[bytes, AwicGoldenModel], enclave_public: bytes
    ) -> None:
        self.cluster_id = cluster_id
        self._key = X25519PrivateKey.generate()
        self.models = models
        self.enclave_public = enclave_public

    @property
    def public_key(self) -> bytes:
        return x25519_public(self._key)

    def compute(self, model: AwicGoldenModel, prompt: list[int]) -> list[int]:
        """The cluster's workload (overridden by cheating clusters in adversarial tests)."""
        return model.run(prompt)

    def serve(self, request: InferenceRequest, provider_public: bytes) -> InferenceResponse:
        prompt = list(open_sealed(request.sealed, request.aad, self.cluster_id, self._key))
        tokens = self.compute(self.models[request.model_id], prompt)[: request.max_output_len]
        aad = response_aad(request.request_id, len(tokens))
        sealed = seal(
            bytes(tokens), aad, {PROVIDER_RECIPIENT: provider_public, ENCLAVE_ID: self.enclave_public}
        )
        return InferenceResponse(request.request_id, len(tokens), sealed)


@dataclass(frozen=True)
class TapEntry:
    index: int
    request_id: bytes
    commitment: bytes
    chain: bytes
    request: InferenceRequest
    response: InferenceResponse


@dataclass
class NetworkTap:
    """Mirrors every request/response pair into an append-only hash chain (ciphertext only)."""

    entries: list[TapEntry] = field(default_factory=list)
    head: bytes = hashlib.sha256(b"hwgov-tap-genesis").digest()

    def record(self, request: InferenceRequest, response: InferenceResponse) -> TapEntry:
        commitment = hashlib.sha256(request.to_bytes() + response.to_bytes()).digest()
        self.head = hashlib.sha256(self.head + commitment).digest()
        entry = TapEntry(len(self.entries), request.request_id, commitment, self.head, request, response)
        self.entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        head = hashlib.sha256(b"hwgov-tap-genesis").digest()
        for entry in self.entries:
            if (
                hashlib.sha256(entry.request.to_bytes() + entry.response.to_bytes()).digest()
                != entry.commitment
            ):
                return False
            head = hashlib.sha256(head + entry.commitment).digest()
            if head != entry.chain:
                return False
        return head == self.head

    def sample(self, beacon: bytes, rate: float) -> list[TapEntry]:
        """Entries selected for recomputation by the (later-revealed) epoch beacon."""
        return [entry for entry in self.entries if selected(beacon, entry.commitment, rate)]


@dataclass
class TrafficCounters:
    requests: int = 0
    bytes_in: int = 0
    bytes_out: int = 0


class InternationalRouter:
    """The only path between providers and isolated clusters; enforces metadata policy, never decrypts."""

    def __init__(self, whitelist: set[bytes], max_prompt: int, max_output: int) -> None:
        self.whitelist = whitelist
        self.max_prompt = max_prompt
        self.max_output = max_output
        self.providers: dict[bytes, bytes] = {}
        self.clusters: list[InferenceCluster] = []
        self.tap = NetworkTap()
        self.counters: dict[bytes, TrafficCounters] = {}
        self._served: set[bytes] = set()

    def register_provider(self, provider_id: bytes, x25519_public_key: bytes) -> None:
        self.providers[provider_id] = x25519_public_key

    def attach_cluster(self, cluster: InferenceCluster) -> None:
        self.clusters.append(cluster)
        self.counters[cluster.cluster_id] = TrafficCounters()

    def submit(self, request: InferenceRequest) -> InferenceResponse:
        if request.provider_id not in self.providers:
            raise RouterRejectionError("unregistered provider")
        if request.model_id not in self.whitelist:
            raise RouterRejectionError("model not whitelisted")
        if (
            not 1 <= request.prompt_len <= self.max_prompt
            or not 1 <= request.max_output_len <= self.max_output
        ):
            raise RouterRejectionError("metadata out of bounds")
        if request.request_id in self._served:
            raise RouterRejectionError("duplicate request id (replay)")
        targets = [rid for rid, _, _ in request.sealed.wrapped if rid != ENCLAVE_ID]
        cluster = next((c for c in self.clusters if [c.cluster_id] == targets), None)
        if cluster is None or request.model_id not in cluster.models:
            raise RouterRejectionError("request is not sealed to one isolated cluster serving this model")
        if not payload_conforms(request.sealed, request.prompt_len, {cluster.cluster_id, ENCLAVE_ID}):
            raise RouterRejectionError("declared prompt length or recipients do not match the payload")
        response = cluster.serve(request, self.providers[request.provider_id])
        if (
            response.request_id != request.request_id
            or not 0 <= response.output_len <= request.max_output_len
            or not payload_conforms(response.sealed, response.output_len, {PROVIDER_RECIPIENT, ENCLAVE_ID})
        ):
            raise RouterRejectionError("cluster response violates metadata policy (id/length/recipients)")
        self._served.add(request.request_id)
        counters = self.counters[cluster.cluster_id]
        counters.requests += 1
        counters.bytes_in += len(request.to_bytes())
        counters.bytes_out += len(response.to_bytes())
        self.tap.record(request, response)
        return response


def make_request(
    request_id: bytes,
    provider_id: bytes,
    model_id: bytes,
    prompt: list[int],
    *,
    max_output: int,
    cluster: InferenceCluster,
    enclave_public: bytes,
) -> InferenceRequest:
    """Provider-side helper: seal a prompt to the cluster and the recomputation enclave."""
    aad = request_aad(request_id, provider_id, model_id, len(prompt), max_output)
    sealed = seal(bytes(prompt), aad, {cluster.cluster_id: cluster.public_key, ENCLAVE_ID: enclave_public})
    return InferenceRequest(request_id, provider_id, model_id, len(prompt), max_output, sealed)
