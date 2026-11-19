"""Multi-GPU TEE attestation chain, cryptographic escrow, Proof-of-Work validation."""

from __future__ import annotations

import hashlib
import os
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from hwgov import escrow
from hwgov import pow as pw
from hwgov import tee_chain as tc
from hwgov.router.sealing import x25519_public
from hwgov.wire import public_bytes

CODE = {s: hashlib.sha256(s.encode()).digest() for s in tc.STAGES}


def _pipeline(
    vendor: tc.Vendor, gpus: int = 4
) -> tuple[tc.StageRecord, tc.StageRecord, tc.EvalResult, tc.StageRecord, dict[str, bytes], list[tc.Gpu]]:
    nonces = {s: os.urandom(32) for s in tc.STAGES}
    trainers = [tc.Gpu(vendor) for _ in range(gpus)]
    shards = [hashlib.sha256(b"weights-shard-%d" % i).digest() for i in range(gpus)]
    dataset = hashlib.sha256(b"dataset").digest()
    train = tc.run_stage(trainers, "train", CODE["train"], dataset, shards, nonce=nonces["train"])
    evaluators = [tc.Gpu(vendor) for _ in range(2)]
    scores = [b"\x01" * 32, b"\x02" * 32]
    evaluation = tc.run_stage(evaluators, "eval", CODE["eval"], train.output, scores, nonce=nonces["eval"])
    result = evaluators[0].sign_result(train.output, passed=True)
    deployers = [tc.Gpu(vendor) for _ in range(2)]
    serving = [b"\x03" * 32] * 2
    deploy = tc.run_stage(deployers, "deploy", CODE["deploy"], train.output, serving, nonce=nonces["deploy"])
    return train, evaluation, result, deploy, nonces, trainers


@pytest.fixture
def setup() -> tuple[tc.Vendor, tc.ChainPolicy]:
    vendor = tc.Vendor()
    return vendor, tc.ChainPolicy(vendor.root_public, {s: {CODE[s]} for s in tc.STAGES})


def test_attested_pipeline_verifies(setup: tuple[tc.Vendor, tc.ChainPolicy]) -> None:
    vendor, policy = setup
    train, evaluation, result, deploy, nonces, _ = _pipeline(vendor)
    assert tc.verify_chain(train, evaluation, result, deploy, policy=policy, nonces=nonces) == []


def test_chain_negatives(setup: tuple[tc.Vendor, tc.ChainPolicy]) -> None:
    vendor, policy = setup
    train, evaluation, result, deploy, nonces, trainers = _pipeline(vendor)

    def problems(
        t: tc.StageRecord = train,
        e: tc.StageRecord = evaluation,
        r: tc.EvalResult = result,
        d: tc.StageRecord = deploy,
    ) -> list[str]:
        return tc.verify_chain(t, e, r, d, policy=policy, nonces=nonces)

    rogue = tc.Gpu(None)  # an unattested accelerator joins the training set
    extra = rogue.report(
        "train", CODE["train"], train.input_digest, b"\x09" * 32, nonce=nonces["train"], index=4
    )
    widened = replace(train, reports=(*train.reports, extra), declared_devices=5)
    assert any("not issued by the vendor root" in p for p in problems(t=widened))
    missing = replace(train, reports=train.reports[:3])
    assert any("reports for 4 declared" in p for p in problems(t=missing))
    policy.revoked.add(trainers[1].cert.device_id)
    assert any("revoked" in p for p in problems())
    policy.revoked.clear()
    shards = [r.shard for r in train.reports]
    stale = tc.run_stage(trainers, "train", CODE["train"], train.input_digest, shards, nonce=b"\x00" * 32)
    assert any("fresh nonce" in p for p in problems(t=stale))
    swapped = replace(deploy, input_digest=hashlib.sha256(b"other model").digest())
    assert any("not the evaluated model" in p for p in problems(d=swapped))
    unevaluated = replace(evaluation, input_digest=hashlib.sha256(b"other").digest())
    assert any("different model" in p for p in problems(e=unevaluated))
    forged = replace(result, signature=Ed25519PrivateKey.generate().sign(result.body()))
    assert any("not signed inside the evaluation TEE" in p for p in problems(r=forged))
    tampered = replace(train.reports[0], shard=b"\xff" * 32)
    assert any(
        "bad report signature" in p
        for p in problems(t=replace(train, reports=(tampered, *train.reports[1:])))
    )
    policy.whitelist["deploy"] = set()
    assert any("not whitelisted" in p for p in problems())


def test_escrow_commit_disclose_and_dispute() -> None:
    declarant = Ed25519PrivateKey.generate()
    agent = X25519PrivateKey.generate()
    items = [f'{{"site":"dc-{i}","h100e":{1000 * (i + 1)}}}'.encode() for i in range(7)]
    com, opening, sealed = escrow.commit(declarant, b"decl-2027-Q1", items, x25519_public(agent))
    pub = public_bytes(declarant)
    for i in (0, 3, 6):
        assert escrow.verify_disclosure(com, pub, escrow.disclose(opening, i))
    d = escrow.disclose(opening, 2)
    assert not escrow.verify_disclosure(
        com, pub, replace(d, item=b'{"site":"dc-2","h100e":1}')
    )  # changed story
    assert not escrow.verify_disclosure(com, pub, replace(d, salt=os.urandom(32)))
    assert not escrow.verify_disclosure(com, pub, replace(d, index=9))
    assert escrow.agent_open(com, sealed, agent) == items
    com2, _, _ = escrow.commit(declarant, b"decl-2027-Q1", items[:-1], x25519_public(agent))
    assert escrow.equivocation(com, com2, pub)
    with pytest.raises(ValueError, match="escrow digest"):
        escrow.agent_open(com2, sealed, agent)


def test_pow_validator_accepts_mining_and_flags_diverted_compute() -> None:
    prev, merkle, bits = hashlib.sha256(b"job").digest(), hashlib.sha256(b"txs").digest(), 10
    nonces = pw.mine(prev, merkle, 1_700_000_000, bits, start_nonce=0, budget=40_000)
    shares = [pw.header(prev, merkle, 1_700_000_000, bits, n) for n in nonces]
    assert 20 < len(shares) < 60  # ~40,000 / 1024 = 39 expected
    honest = pw.PowValidator(prev, merkle, bits).audit(shares, declared_hashrate=40_000 / 10, seconds=10)
    assert honest.valid == len(shares) and not honest.underperforming
    # The same hardware declares 10x the hash rate it actually spends on mining (rest goes to AI training).
    diverted = pw.PowValidator(prev, merkle, bits).audit(shares, declared_hashrate=400_000 / 10, seconds=10)
    assert diverted.underperforming
    v = pw.PowValidator(prev, merkle, bits)
    miss = next(n for n in range(10**6) if n not in nonces)  # a nonce whose hash is above the share target
    junk = [
        shares[0],
        shares[0],
        pw.header(b"\x00" * 32, merkle, 1, bits, nonces[1]),
        b"short",
        pw.header(prev, merkle, 1_700_000_000, bits, miss),
    ]
    audit = v.audit(junk, declared_hashrate=1.0, seconds=1.0)
    assert audit.valid == 1 and audit.rejected == {
        "duplicate": 1,
        "stale job": 1,
        "malformed": 1,
        "above target": 1,
    }
