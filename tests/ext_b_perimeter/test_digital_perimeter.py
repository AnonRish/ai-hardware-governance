"""Adversarial #13 — FLI Annex B.2 commitment binding and the digital perimeter; auditor-managed log.

* A prover commits to its dataset, training code and weights inside the perimeter; flipping a single bit in
  any committed leaf (or its inclusion proof) makes the neutral verifier's spot check fail, and a verification
  result published for one commitment does not verify against a re-commitment of mutated data.
* Every crossing is authenticated-encrypted and metered by both gateways and a passive tap: tampered,
  replayed, dropped or gateway-bypassing traffic is rejected or shows up in the three-way reconciliation.
* The auditor's hash-chained log detects edits, deletions, truncation and forked (equivocating) checkpoints.
"""

from __future__ import annotations

import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.perimeter.audit_log import AuditLog, Entry, verify_entry_inclusion, verify_log
from hwgov.perimeter.digital_perimeter import (
    SHARDS,
    Gateway,
    MeterReading,
    PerimeterError,
    Side,
    SpotCheck,
    VerificationResult,
    WireTap,
    check_spot,
    commit_prover,
    open_leaf,
    publish_result,
    reconcile,
    verify_prover_commitment,
    verify_result,
)
from hwgov.perimeter.merkle import inclusion_proof, merkle_root, verify_inclusion
from hwgov.wire import public_bytes

SESSION = bytes(range(16))


def _key(label: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"hwgov-test:{label}".encode()).digest())


def _flip(data: bytes, bit: int) -> bytes:
    out = bytearray(data)
    out[bit // 8] ^= 1 << (bit % 8)
    return bytes(out)


SHARD_DATA = {
    "dataset": [f"record-{i}".encode() * 3 for i in range(11)],
    "code": [b"import torch\n", b"model = build()\n", b"train(model)\n"],
    "checkpoint": [hashlib.sha256(f"weights-{i}".encode()).digest() * 4 for i in range(7)],
}


@pytest.fixture
def channel() -> tuple[Gateway, Gateway, WireTap, dict[str, bytes]]:
    pk, vk, tk = _key("prover-gw"), _key("verifier-gw"), _key("tap")
    prover = Gateway(Side.PROVER, pk, public_bytes(vk), SESSION, egress_budget_bytes=4_096)
    verifier = Gateway(Side.VERIFIER, vk, public_bytes(pk), SESSION, egress_budget_bytes=1 << 20)
    prover.accept(verifier.hello())
    verifier.accept(prover.hello())
    keys = {"prover": public_bytes(pk), "verifier": public_bytes(vk), "tap": public_bytes(tk)}
    return prover, verifier, WireTap(tk, SESSION), keys


def _cross(sender: Gateway, receiver: Gateway, tap: WireTap, payload: bytes) -> bytes:
    frame = sender.send(payload)
    tap.observe(frame)
    return receiver.receive(frame)


def _readings(prover: Gateway, verifier: Gateway, tap: WireTap) -> dict[str, MeterReading]:
    return {"prover": prover.reading(), "verifier": verifier.reading(), "tap": tap.reading()}


def test_rfc6962_inclusion_proofs_for_every_size_and_index() -> None:
    for n in range(1, 18):
        leaves = [bytes([i]) * (i + 1) for i in range(n)]
        root = merkle_root(leaves)
        for i in range(n):
            proof = inclusion_proof(leaves, i)
            assert verify_inclusion(root, leaves[i], i, n, proof)
            assert not verify_inclusion(root, leaves[i] + b"x", i, n, proof)
            assert not verify_inclusion(root, leaves[i], (i + 1) % n, n, proof) or n == 1


@pytest.mark.parametrize("shard", SHARDS)
def test_one_bit_mutation_of_any_committed_shard_fails_the_spot_check(shard: str) -> None:
    key = _key("prover")
    commitment, signature = commit_prover(key, 7, **SHARD_DATA)
    assert verify_prover_commitment(public_bytes(key), commitment, signature)
    leaves = SHARD_DATA[shard]
    for index in range(len(leaves)):
        spot = open_leaf(shard, leaves, index)
        assert check_spot(commitment, SpotCheck.decode(spot.encode()))
        for bit in (0, 7, 8 * len(leaves[index]) - 1):
            assert not check_spot(commitment, SpotCheck(shard, index, _flip(leaves[index], bit), spot.proof))
        if spot.proof:
            bad_proof = (_flip(spot.proof[0], 3), *spot.proof[1:])
            assert not check_spot(commitment, SpotCheck(shard, index, leaves[index], bad_proof))
    other = SHARDS[(SHARDS.index(shard) + 1) % len(SHARDS)]
    assert not check_spot(commitment, SpotCheck(other, 0, leaves[0], open_leaf(shard, leaves, 0).proof))


def test_published_result_binds_the_exact_commitment() -> None:
    prover, agency = _key("prover"), _key("agency-verifier")
    commitment, signature = commit_prover(prover, 3, **SHARD_DATA)
    result = VerificationResult(
        hashlib.sha256(b"program").digest(), commitment.digest(), hashlib.sha256(b"result").digest(), 1, 3
    )
    result_sig = publish_result(agency, result)
    assert verify_result(public_bytes(agency), result, result_sig, commitment)
    mutated = dict(
        SHARD_DATA, code=[_flip(SHARD_DATA["code"][1], 5), *SHARD_DATA["code"][:1], *SHARD_DATA["code"][2:]]
    )
    recommitted, _ = commit_prover(prover, 3, **mutated)
    assert not verify_result(public_bytes(agency), result, result_sig, recommitted)
    assert not verify_prover_commitment(
        public_bytes(prover), recommitted, signature
    )  # old signature, new data
    assert not verify_result(public_bytes(prover), result, result_sig, commitment)  # not the Agency's key


def test_reconciled_traffic_and_spot_checks_through_the_gateways(
    channel: tuple[Gateway, Gateway, WireTap, dict[str, bytes]],
) -> None:
    prover, verifier, tap, keys = channel
    key = _key("prover")
    commitment, _ = commit_prover(key, 1, **SHARD_DATA)
    for index in range(3):
        spot = SpotCheck.decode(
            _cross(prover, verifier, tap, open_leaf("dataset", SHARD_DATA["dataset"], index).encode())
        )
        assert check_spot(commitment, spot)
    assert _cross(verifier, prover, tap, b"next challenge") == b"next challenge"
    assert reconcile(_readings(prover, verifier, tap), keys) == []


def test_tampered_replayed_and_dropped_frames_are_caught(
    channel: tuple[Gateway, Gateway, WireTap, dict[str, bytes]],
) -> None:
    prover, verifier, tap, keys = channel
    frame = prover.send(b"weights shard 0")
    tap.observe(frame)
    with pytest.raises(PerimeterError):
        verifier.receive(_flip(frame, 8 * 20 + 1))  # ciphertext bit flip: authentication fails
    assert verifier.receive(frame) == b"weights shard 0"
    with pytest.raises(PerimeterError):
        verifier.receive(frame)  # replay: out of sequence
    dropped = prover.send(b"never delivered")
    tap.observe(dropped)
    findings = reconcile(_readings(prover, verifier, tap), keys)
    assert any("PROVER_TO_VERIFIER" in f for f in findings)
    assert verifier.violations


def test_traffic_bypassing_the_gateways_shows_up_on_the_tap(
    channel: tuple[Gateway, Gateway, WireTap, dict[str, bytes]],
) -> None:
    prover, verifier, tap, keys = channel
    _cross(prover, verifier, tap, b"declared")
    tap.observe(b"exfiltrated weights over a side link")  # never passed a gateway
    findings = reconcile(_readings(prover, verifier, tap), keys)
    assert findings and "unnoticed" in findings[0]


def test_forged_meter_reading_and_egress_budget(
    channel: tuple[Gateway, Gateway, WireTap, dict[str, bytes]],
) -> None:
    prover, verifier, tap, keys = channel
    readings = _readings(prover, verifier, tap)
    readings["tap"] = prover.reading()  # the prover's own reading presented as the tap's
    assert any("tap" in f for f in reconcile(readings, keys))
    frame_bytes = 17 + 200 + 16  # header + payload + GCM tag
    for _ in range(4_096 // frame_bytes):
        _cross(prover, verifier, tap, bytes(200))
    with pytest.raises(PerimeterError, match="budget"):
        prover.send(bytes(200))
    prover.new_period()
    assert _cross(prover, verifier, tap, b"ok again") == b"ok again"


def test_handshake_rejects_an_unregistered_peer() -> None:
    pk, vk, mallory = _key("prover-gw"), _key("verifier-gw"), _key("mallory")
    verifier = Gateway(Side.VERIFIER, vk, public_bytes(pk), SESSION, egress_budget_bytes=1024)
    impostor = Gateway(Side.PROVER, mallory, public_bytes(vk), SESSION, egress_budget_bytes=1024)
    with pytest.raises(PerimeterError, match="registered"):
        verifier.accept(impostor.hello())
    with pytest.raises(PerimeterError):
        verifier.send(b"no keys yet")


def test_auditor_log_detects_edits_deletions_truncation_and_forks() -> None:
    auditor = _key("auditor")
    log = AuditLog(auditor)
    for t in range(6):
        log.append(100 + t, "workload", f"job-{t}".encode())
    cp6 = log.checkpoint()
    pub = public_bytes(auditor)
    assert verify_log(log.entries, [cp6], pub) == []
    assert verify_entry_inclusion(cp6, log.entries[3], log.prove(3), pub)
    edited = list(log.entries)
    e = edited[2]
    edited[2] = Entry(e.seq, e.prev, e.time, e.kind, hashlib.sha256(b"rewritten").digest())
    assert verify_log(edited, [cp6], pub)
    assert verify_log(log.entries[:2] + log.entries[3:], [cp6], pub)  # deletion
    assert any("truncated" in f for f in verify_log(log.entries[:4], [cp6], pub))
    fork = AuditLog(auditor)
    for t in range(6):
        fork.append(100 + t, "workload", f"other-{t}".encode())
    assert any("equivocation" in f for f in verify_log(log.entries, [cp6, fork.checkpoint()], pub))
    with pytest.raises(ValueError, match="backwards"):
        log.append(50, "late", b"backdated")
