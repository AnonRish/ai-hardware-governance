"""Bottlenecked single-layer distributed inference (MIRI pp. 47, 110).

"A small part of inference computation (e.g. one layer of a model) could happen in a centralized data
center which is subject to monitoring": every forward pass must call the monitored service for the critical
layer, so all inference is known; decentralized clusters also report their token inputs/outputs, and the
service re-runs a beacon-sampled fraction end-to-end "to ensure the submitted inputs, activations, and
outputs match". Detected deviations:

* activations submitted to the critical layer that are not derived from the reported prompt (using the
  bottleneck as a generic oracle, or fabricating traffic);
* outputs produced with a surrogate of the critical layer (bypassing monitoring);
* layer calls without a matching token report, and reports without layer calls.

The model is a small deterministic integer residual MLP language model (exact recomputation).
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass, field

from hwgov.awic.model import clamp8, rq
from hwgov.beacon import selected

Vector = tuple[int, ...]


@dataclass(frozen=True)
class LayeredModel:
    """Embedding E, residual layers W[0..L-1] (h <- sat(h + relu(rq(W h)))), unembedding U."""

    embed: tuple[Vector, ...]
    layers: tuple[tuple[Vector, ...], ...]
    unembed: tuple[Vector, ...]

    @staticmethod
    def generate(seed: int, vocab: int = 16, width: int = 8, n_layers: int = 4) -> LayeredModel:
        rng = random.Random(seed)  # noqa: S311 - reproducible model weights, not a security use

        def mat(rows: int, cols: int, bound: int) -> tuple[Vector, ...]:
            return tuple(tuple(rng.randint(-bound, bound) for _ in range(cols)) for _ in range(rows))

        return LayeredModel(
            mat(vocab, width, 90),
            tuple(mat(width, width, 24) for _ in range(n_layers)),
            mat(vocab, width, 24),
        )

    def layer(self, index: int, h: Vector) -> Vector:
        weights = self.layers[index]
        return tuple(
            clamp8(h[i] + max(0, rq(sum(w * x for w, x in zip(row, h, strict=True)), 6)))
            for i, row in enumerate(weights)
        )

    def logits(self, h: Vector) -> list[int]:
        return [sum(w * x for w, x in zip(row, h, strict=True)) for row in self.unembed]

    def next_token(self, h: Vector) -> int:
        scores = self.logits(h)
        return max(range(len(scores)), key=lambda i: (scores[i], -i))

    def run(self, prompt: list[int], n_new: int) -> list[int]:
        """Greedy decoding conditioned on the last token (sufficient for the bottleneck protocol)."""
        out: list[int] = []
        token = prompt[-1]
        for _ in range(n_new):
            h = self.embed[token]
            for i in range(len(self.layers)):
                h = self.layer(i, h)
            token = self.next_token(h)
            out.append(token)
        return out


def _digest(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


@dataclass
class LayerCall:
    request_id: bytes
    step: int
    activation_in: Vector
    activation_out: Vector


@dataclass
class TokenReport:
    request_id: bytes
    prompt: list[int]
    output: list[int]


@dataclass
class BottleneckAudit:
    sampled: int
    output_mismatches: list[bytes] = field(default_factory=list)
    activation_mismatches: list[bytes] = field(default_factory=list)
    unreported_calls: list[bytes] = field(default_factory=list)
    reports_without_calls: list[bytes] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not (
            self.output_mismatches
            or self.activation_mismatches
            or self.unreported_calls
            or self.reports_without_calls
        )


class BottleneckService:
    """Monitored service: the only holder of the critical layer; logs every call."""

    def __init__(self, model: LayeredModel, critical: int) -> None:
        self._model = model
        self.critical = critical
        self.calls: list[LayerCall] = []
        self.reports: dict[bytes, TokenReport] = {}

    def forward_critical(self, request_id: bytes, step: int, activation: Vector) -> Vector:
        out = self._model.layer(self.critical, activation)
        self.calls.append(LayerCall(request_id, step, activation, out))
        return out

    def report(self, request_id: bytes, prompt: list[int], output: list[int]) -> None:
        self.reports[request_id] = TokenReport(request_id, list(prompt), list(output))

    def audit(self, beacon: bytes, rate: float) -> BottleneckAudit:
        called = {c.request_id for c in self.calls}
        audit = BottleneckAudit(sampled=0)
        audit.unreported_calls = sorted(called - set(self.reports))
        audit.reports_without_calls = sorted(set(self.reports) - called)
        for request_id, rep in sorted(self.reports.items()):
            commitment = _digest(request_id, bytes(rep.prompt), bytes(rep.output))
            if not selected(beacon, commitment, rate):
                continue
            audit.sampled += 1
            expected_out = self._model.run(rep.prompt, len(rep.output))
            if expected_out != rep.output:
                audit.output_mismatches.append(request_id)
            # Re-derive every critical-layer input the request should have produced.
            expected_inputs: list[Vector] = []
            token = rep.prompt[-1]
            for _ in range(len(rep.output)):
                h = self._model.embed[token]
                for i in range(self.critical):
                    h = self._model.layer(i, h)
                expected_inputs.append(h)
                h = self._model.layer(self.critical, h)
                for i in range(self.critical + 1, len(self._model.layers)):
                    h = self._model.layer(i, h)
                token = self._model.next_token(h)
            submitted = [
                c.activation_in
                for c in sorted(self.calls, key=lambda c: c.step)
                if c.request_id == request_id
            ]
            if submitted != expected_inputs:
                audit.activation_mismatches.append(request_id)
        return audit


class DecentralizedCluster:
    """Unmonitored cluster holding every layer except the critical one."""

    def __init__(self, model: LayeredModel, service: BottleneckService) -> None:
        self._model = model
        self.service = service

    def critical(self, request_id: bytes, step: int, h: Vector) -> Vector:
        return self.service.forward_critical(request_id, step, h)

    def infer(self, request_id: bytes, prompt: list[int], n_new: int, *, report: bool = True) -> list[int]:
        out: list[int] = []
        token = prompt[-1]
        for step in range(n_new):
            h = self._model.embed[token]
            for i in range(len(self._model.layers)):
                h = (
                    self.critical(request_id, step, h)
                    if i == self.service.critical
                    else self._model.layer(i, h)
                )
            token = self._model.next_token(h)
            out.append(token)
        if report:
            self.service.report(request_id, prompt, out)
        return out


class SurrogateCluster(DecentralizedCluster):
    """Adversarial: replaces the critical layer by a local surrogate (identity) to hide inference volume.

    ``shadow_calls`` is the adversary's own record of the layer evaluations it kept off the monitored service.
    """

    def __init__(self, model: LayeredModel, service: BottleneckService) -> None:
        super().__init__(model, service)
        self.shadow_calls: list[tuple[bytes, int]] = []

    def critical(self, request_id: bytes, step: int, h: Vector) -> Vector:
        self.shadow_calls.append((request_id, step))
        return h


class FabricatingCluster(DecentralizedCluster):
    """Adversarial: smuggles attacker-chosen activations through the critical layer alongside real traffic
    (using the monitored layer as a generic oracle under cover of a legitimate request)."""

    def critical(self, request_id: bytes, step: int, h: Vector) -> Vector:
        probe = tuple(
            (x * 3 + 7) % 64 - 32 for x in h
        )  # attacker-chosen operand, not derived from the prompt
        self.service.forward_critical(request_id, step, probe)
        return self.service.forward_critical(request_id, step, h)
