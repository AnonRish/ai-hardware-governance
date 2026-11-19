"""Certified-random initialisation, certified data order and Proof-of-Training-Transcript verification
(MIRI pp. 84-86: "One major risk is that an AI developer will split up a large training run into numerous
small training runs to avoid detection. This can perhaps be avoided by having model training start by
initializing model weights randomly, e.g., according to a set seed, which a verifier can then replicate ...
It may also be necessary to require that the order of training data be decided through a certified-random
process"; "re-running segments of training to ensure they reach the claimed end-point").

* The seed for run ``run_id`` is HMAC-derived from a multi-party commit-reveal beacon output
  (``hwgov.beacon``) that did not exist before the run was registered, so neither initial weights nor
  data order can be chosen (e.g. to continue another run's weights) by the developer.
* Training is a deterministic integer SGD (fixed-point linear model) so segment re-runs are bit-exact; for
  float training a tolerance comparison replaces equality (``hwgov.recompute.logits_close``).
* The transcript is a complete, position-bound checkpoint sequence (one every ``checkpoint_every`` steps)
  whose weight digests are reported by *registered* chips themselves (FlexHEG ``SNP1`` snapshot reports,
  device-signed, nonce bound to (run, step), strictly increasing report counter).
* The run specification is the one recorded at registration, never the prover's copy.
* Verification: init digest == certified init; batch order == certified permutation; a *later* beacon
  selects checkpoint intervals that are re-run in the mutually trusted data centre from the revealed
  start weights; every reported digest must match.

This is a protocol model at toy scale; real Proof-of-Learning robustness against adversarial "spoofed"
transcripts is an open research question (MIRI: "Robustness to adversaries is unclear").
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from collections.abc import Collection
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.beacon import hmac_drbg_bytes, selected
from hwgov.wire import CTX_SNAPSHOT, SnapshotReport, public_bytes, sign, verify

Weights = tuple[int, ...]
Example = tuple[tuple[int, ...], int]
FRAC = 8  # fixed-point fraction bits of weights / features


def run_seed(beacon: bytes, run_id: bytes) -> bytes:
    return hmac.new(beacon, b"HWGOV-RUN-SEED-v1" + run_id, hashlib.sha256).digest()


def checkpoint_nonce(run_id: bytes, step: int) -> bytes:
    """SNP1 report nonce binding a checkpoint report to one (run, step)."""
    return hashlib.sha256(b"HWGOV-CHECKPOINT-v1" + run_id + struct.pack(">Q", step)).digest()[:16]


def certified_init(seed: bytes, dim: int) -> Weights:
    """Initial weights in [-128, 127] (Q.8) drawn from HMAC-DRBG(seed)."""
    raw = hmac_drbg_bytes(seed, b"init", dim)
    return tuple(b - 256 if b > 127 else b for b in raw)


def certified_order(seed: bytes, n: int) -> list[int]:
    """Fisher-Yates permutation of ``n`` dataset indices driven by HMAC-DRBG(seed)."""
    order = list(range(n))
    stream = hmac_drbg_bytes(seed, b"data-order", 8 * max(n, 1))
    for i in range(n - 1, 0, -1):
        r = int.from_bytes(stream[8 * i : 8 * i + 8], "big") % (i + 1)
        order[i], order[r] = order[r], order[i]
    return order


def weights_digest(w: Weights) -> bytes:
    return hashlib.sha256(struct.pack(f">{len(w)}i", *w)).digest()


def sgd_step(w: Weights, batch: list[Example], lr_shift: int = 6) -> Weights:
    """One integer SGD step on squared error: w -= (sum (w.x - y) x) >> (FRAC + lr_shift)."""
    grad = [0] * len(w)
    for x, y in batch:
        err = (sum(wi * xi for wi, xi in zip(w, x, strict=True)) >> FRAC) - y
        for i, xi in enumerate(x):
            grad[i] += err * xi
    return tuple(wi - (gi >> (FRAC + lr_shift)) for wi, gi in zip(w, grad, strict=True))


@dataclass(frozen=True)
class RunSpec:
    run_id: bytes
    dataset_root: bytes
    dim: int
    batch_size: int
    steps: int
    checkpoint_every: int


def dataset_root(data: list[Example]) -> bytes:
    h = hashlib.sha256(b"HWGOV-DATASET-v1")
    for x, y in data:
        h.update(struct.pack(f">{len(x)}ii", *x, y))
    return h.digest()


@dataclass(frozen=True)
class Checkpoint:
    step: int
    digest: bytes
    report_body: bytes  # SNP1, shard_digest = weights digest
    report_sig: bytes


@dataclass
class Transcript:
    spec: RunSpec
    batch_order: list[int]
    checkpoints: list[Checkpoint] = field(default_factory=list)
    device_public: bytes = b""


class TrainingChip:
    """Chip-side snapshot reporting (stands in for the FlexHEG secure processor)."""

    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.generate()
        self.device_id = hashlib.sha256(public_bytes(self._key)).digest()
        self.public = public_bytes(self._key)
        self._seq = 0

    def snapshot(self, digest: bytes, nonce: bytes) -> tuple[bytes, bytes]:
        self._seq += 1
        body = SnapshotReport(self.device_id, nonce[:16], self._seq, digest, 0, 1, 2).body()
        return body, sign(self._key, CTX_SNAPSHOT, body)


def train(
    spec: RunSpec,
    data: list[Example],
    order: list[int],
    init: Weights,
    chip: TrainingChip,
    *,
    tamper: dict[int, Weights] | None = None,
) -> tuple[Transcript, dict[int, Weights]]:
    """Run training, recording chip-signed checkpoints. ``tamper`` (adversarial) replaces the weights at
    given steps (e.g. splicing in another run's progress). Returns the transcript and the private
    checkpoint weights (revealed only to the mutually trusted data centre on request)."""
    w = init
    store: dict[int, Weights] = {}
    tr = Transcript(spec, list(order), device_public=chip.public)

    def record(step: int) -> None:
        store[step] = w
        digest = weights_digest(w)
        body, sig = chip.snapshot(digest, checkpoint_nonce(spec.run_id, step))
        tr.checkpoints.append(Checkpoint(step, digest, body, sig))

    record(0)
    for step in range(1, spec.steps + 1):
        start = ((step - 1) * spec.batch_size) % len(order)
        batch = [data[order[(start + k) % len(order)]] for k in range(spec.batch_size)]
        w = sgd_step(w, batch)
        if tamper and step in tamper:
            w = tamper[step]
        if step % spec.checkpoint_every == 0:
            record(step)
    return tr, store


@dataclass
class TranscriptVerdict:
    problems: list[str] = field(default_factory=list)
    rerun_segments: list[int] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not self.problems


def _report_problems(tr: Transcript, spec: RunSpec) -> list[str]:
    """Each checkpoint report: chip signature, digest, (run, step) binding, increasing report counter."""
    out = []
    last_seq = 0
    for cp in tr.checkpoints:
        if not verify(tr.device_public, CTX_SNAPSHOT, cp.report_body, cp.report_sig):
            out.append(f"checkpoint {cp.step}: bad chip signature")
            continue
        report = SnapshotReport.parse(cp.report_body)
        if report.shard_digest != cp.digest:
            out.append(f"checkpoint {cp.step}: chip-reported digest differs from the transcript")
        if report.report_nonce != checkpoint_nonce(spec.run_id, cp.step):
            out.append(f"checkpoint {cp.step}: report not bound to this run and step")
        if report.report_seq <= last_seq:
            out.append(f"checkpoint {cp.step}: chip report counter did not increase")
        last_seq = report.report_seq
    return out


def _rerun(
    v: TranscriptVerdict,
    tr: Transcript,
    spec: RunSpec,
    data: list[Example],
    selection: tuple[bytes, float],
    *,
    reveal: dict[int, Weights],
) -> None:
    """Re-run every beacon-selected checkpoint interval from the revealed start weights."""
    audit_beacon, rate = selection
    for a, b in zip(tr.checkpoints, tr.checkpoints[1:], strict=False):
        if not selected(audit_beacon, a.digest + b.digest, rate):
            continue
        v.rerun_segments.append(a.step)
        w = reveal.get(a.step)
        if w is None or weights_digest(w) != a.digest:
            v.problems.append(f"segment {a.step}: start weights not revealed / do not match")
            continue
        for step in range(a.step + 1, b.step + 1):
            start = ((step - 1) * spec.batch_size) % len(tr.batch_order)
            batch = [data[tr.batch_order[(start + k) % len(tr.batch_order)]] for k in range(spec.batch_size)]
            w = sgd_step(w, batch)
        if weights_digest(w) != b.digest:
            v.problems.append(f"segment {a.step}->{b.step}: re-run does not reach the reported weights")


def verify_transcript(
    tr: Transcript,
    data: list[Example],
    registration_beacon: bytes,
    audit_beacon: bytes,
    *,
    reveal: dict[int, Weights],
    rate: float,
    registered_spec: RunSpec,
    registered_devices: Collection[bytes],
) -> TranscriptVerdict:
    """Check the registered specification, certified init and order, the registered chip's complete and
    position-bound checkpoint reports, and re-run beacon-selected segments."""
    v = TranscriptVerdict()
    spec = registered_spec
    seed = run_seed(registration_beacon, spec.run_id)
    checks = (
        (tr.spec != registered_spec, "transcript does not match the registered run specification"),
        (
            tr.device_public not in registered_devices,
            "checkpoint reports are not signed by a registered FlexHEG device",
        ),
        (
            [cp.step for cp in tr.checkpoints] != list(range(0, spec.steps + 1, spec.checkpoint_every)),
            "checkpoints missing, duplicated or out of order",
        ),
        (dataset_root(data) != spec.dataset_root, "dataset does not match the registered root"),
        (
            tr.batch_order != certified_order(seed, len(data)),
            "data order is not the certified-random permutation",
        ),
    )
    v.problems += [message for failed, message in checks if failed]
    if not tr.checkpoints or tr.checkpoints[0].step != 0:
        v.problems.append("missing step-0 checkpoint")
        return v
    if tr.checkpoints[0].digest != weights_digest(certified_init(seed, spec.dim)):
        v.problems.append("initial weights are not the certified-random initialisation (split-run?)")
    v.problems += _report_problems(tr, spec)
    _rerun(v, tr, spec, data, (audit_beacon, rate), reveal=reveal)
    return v
