"""Certified-random initialisation / data order and Proof-of-Training-Transcript checks.

Adversarial checklist #9 — split runs: a developer splits one large training run into several registered
"small" runs, continuing the first run's weights or data in the second. Detected because each run's start
weights and data order are bound to a beacon output that did not exist before registration, and because
beacon-selected transcript segments are re-run bit-exactly. Gate 3 regressions: checkpoint reports must come
from a registered chip (RT-05), be complete and bound to (run, step) (RT-16), and the run specification is
the registered one, not the prover's (RT-17).
"""

from __future__ import annotations

import os
import random
from dataclasses import replace

import pytest

from hwgov.beacon import run_round
from hwgov.training_proofs import (
    RunSpec,
    TrainingChip,
    Transcript,
    TranscriptVerdict,
    Weights,
    certified_init,
    certified_order,
    dataset_root,
    run_seed,
    train,
    verify_transcript,
)

DIM = 6
CHIP = TrainingChip()  # FlexHEG-registered chip used by the honest runs
REGISTERED = frozenset({CHIP.public})
Data = list[tuple[tuple[int, ...], int]]


def _data(seed: int, n: int = 64) -> Data:
    rng = random.Random(seed)
    true_w = [rng.randint(-200, 200) for _ in range(DIM)]
    rows = []
    for _ in range(n):
        x = tuple(rng.randint(-256, 256) for _ in range(DIM))
        rows.append((x, (sum(w * xi for w, xi in zip(true_w, x, strict=True)) >> 8) + rng.randint(-3, 3)))
    return rows


def _beacon(tag: bytes) -> bytes:
    return run_round(tag, {"US": os.urandom(32), "CN": os.urandom(32), "IAEA-AI": os.urandom(32)})


def _register(run_id: bytes, data: Data) -> tuple[RunSpec, bytes]:
    spec = RunSpec(run_id, dataset_root(data), DIM, batch_size=8, steps=40, checkpoint_every=5)
    return spec, _beacon(b"registration:" + run_id)  # beacon revealed only after registration


def _honest(spec: RunSpec, beacon: bytes, data: Data) -> tuple[Transcript, dict[int, Weights]]:
    seed = run_seed(beacon, spec.run_id)
    return train(spec, data, certified_order(seed, len(data)), certified_init(seed, DIM), CHIP)


def _verify(
    tr: Transcript,
    spec: RunSpec,
    data: Data,
    beacon: bytes,
    store: dict[int, Weights],
    *,
    rate: float = 1.0,
    audit: bytes | None = None,
    registered: frozenset[bytes] = REGISTERED,
) -> TranscriptVerdict:
    return verify_transcript(
        tr,
        data,
        beacon,
        audit or _beacon(b"audit"),
        reveal=store,
        rate=rate,
        registered_spec=spec,
        registered_devices=registered,
    )


def test_honest_run_verifies_with_full_and_sampled_reruns() -> None:
    data = _data(1)
    spec, beacon = _register(b"run-A", data)
    tr, store = _honest(spec, beacon, data)
    full = _verify(tr, spec, data, beacon, store)
    assert full.valid and len(full.rerun_segments) == 8, full.problems
    sampled = _verify(tr, spec, data, beacon, store, rate=0.3, audit=_beacon(b"audit-2"))
    assert sampled.valid and len(sampled.rerun_segments) < 8


def test_split_run_continuing_previous_weights_is_detected() -> None:
    data = _data(2)
    spec_a, beacon_a = _register(b"run-A", data)
    _, store_a = _honest(spec_a, beacon_a, data)
    # Run B is registered as a fresh small run but secretly starts from run A's final weights.
    spec_b, beacon_b = _register(b"run-B", data)
    seed_b = run_seed(beacon_b, spec_b.run_id)
    tr_b, store_b = train(spec_b, data, certified_order(seed_b, len(data)), store_a[spec_a.steps], CHIP)
    verdict = _verify(tr_b, spec_b, data, beacon_b, store_b)
    assert any("certified-random initialisation" in p for p in verdict.problems)


def test_split_run_continuing_previous_data_order_is_detected() -> None:
    data = _data(3)
    spec_a, beacon_a = _register(b"run-A", data)
    spec_b, beacon_b = _register(b"run-B", data)
    seed_a, seed_b = run_seed(beacon_a, spec_a.run_id), run_seed(beacon_b, spec_b.run_id)
    order_a = certified_order(seed_a, len(data))
    cut = spec_a.steps * spec_a.batch_size % len(data)
    resumed = order_a[cut:] + order_a[:cut]
    tr_b, store_b = train(spec_b, data, resumed, certified_init(seed_b, DIM), CHIP)
    verdict = _verify(tr_b, spec_b, data, beacon_b, store_b)
    assert any("certified-random permutation" in p for p in verdict.problems)


def test_spliced_weights_mid_run_fail_the_segment_rerun() -> None:
    data = _data(4)
    spec, beacon = _register(b"run-C", data)
    seed = run_seed(beacon, spec.run_id)
    spliced = tuple(v + 37 for v in certified_init(seed, DIM))  # progress imported from elsewhere at step 10
    order, init = certified_order(seed, len(data)), certified_init(seed, DIM)
    tr, store = train(spec, data, order, init, CHIP, tamper={10: spliced})
    verdict = _verify(tr, spec, data, beacon, store)
    assert any("re-run does not reach" in p for p in verdict.problems)
    # With sampling, detection probability for one forged segment of 8 is the sampling rate.
    hits = sum(
        not _verify(tr, spec, data, beacon, store, rate=0.5, audit=_beacon(b"a%d" % i)).valid
        for i in range(40)
    )
    assert 10 <= hits <= 30


def test_transcript_tampering_and_wrong_dataset() -> None:
    data = _data(5)
    spec, beacon = _register(b"run-D", data)
    tr, store = _honest(spec, beacon, data)
    tr.checkpoints[3] = replace(tr.checkpoints[3], digest=b"\x00" * 32)  # transcript edited after the fact
    assert any("chip-reported digest" in p for p in _verify(tr, spec, data, beacon, store).problems)
    other = _data(6)
    assert any("registered root" in p for p in _verify(tr, spec, other, beacon, store).problems)


def test_checkpoints_signed_by_an_unregistered_key_are_rejected() -> None:
    # RT-05: the verifier must not trust the key the prover ships inside its own transcript.
    data = _data(7)
    spec, beacon = _register(b"run-E", data)
    seed = run_seed(beacon, spec.run_id)
    forger = TrainingChip()  # not in the FlexHEG registry
    tr, store = train(spec, data, certified_order(seed, len(data)), certified_init(seed, DIM), forger)
    verdict = _verify(tr, spec, data, beacon, store)
    assert any("not signed by a registered FlexHEG device" in p for p in verdict.problems)


def test_checkpoint_sequence_must_be_complete_and_position_bound() -> None:
    # RT-16: dropped checkpoints and reports replayed from another run are rejected.
    data = _data(8)
    spec, beacon = _register(b"run-F", data)
    tr, store = _honest(spec, beacon, data)
    dropped = replace(tr, checkpoints=[cp for cp in tr.checkpoints if cp.step != 20])
    assert any(
        "missing, duplicated or out of order" in p
        for p in _verify(dropped, spec, data, beacon, store).problems
    )
    spec_g, beacon_g = _register(b"run-G", data)
    tr_g, _ = _honest(spec_g, beacon_g, data)
    spliced = replace(
        tr, checkpoints=[tr_g.checkpoints[i] if i == 4 else cp for i, cp in enumerate(tr.checkpoints)]
    )
    problems = _verify(spliced, spec, data, beacon, store).problems
    assert any("not bound to this run and step" in p for p in problems)


def test_transcript_cannot_change_the_registered_specification() -> None:
    # RT-17: a prover that registered 40 steps cannot present a 20-step transcript as that run.
    data = _data(9)
    spec, beacon = _register(b"run-H", data)
    short = replace(spec, steps=20)
    seed = run_seed(beacon, spec.run_id)
    tr, store = train(short, data, certified_order(seed, len(data)), certified_init(seed, DIM), CHIP)
    verdict = _verify(tr, spec, data, beacon, store)
    assert any("does not match the registered run specification" in p for p in verdict.problems)


@pytest.mark.parametrize("n", [1, 2, 17, 64])
def test_certified_order_is_a_permutation(n: int) -> None:
    seed = os.urandom(32)
    order = certified_order(seed, n)
    assert sorted(order) == list(range(n)) and order == certified_order(seed, n)
