"""Checklist item #28: ZKP soundness, completeness and forgery rejection (``tools/zk_vcad``,
ARCHITECTURE.md §20).

[PROTOTYPE_CRYPTO_REQUIRES_AUDIT]. A three-cluster fleet (12 chips, each with its own attestation key) issues
signed, committed period receipts; a notary commits to checkpoint creation epochs; chips record internal R&D
executions. Through the command-line binary (the Python side never sees a group element):

* valid quota / capacity and deployment-lag witnesses prove and verify within measured budgets, and the proof
  sizes are exactly the construction's (3 range + 3 linear-sum proofs; per execution 1 range + 2 Schnorr);
* a 1-cycle quota overflow is refused by the honest prover, and the cheating prover's proof fails;
* a forged hardware receipt - re-signed by an unregistered key, or altered after signing - fails;
* a checkpoint younger than ``deployment_lag_days`` is refused, and the cheating prover's proof fails;
* nothing the verifier reads contains a counter value (zero knowledge of the per-chip values).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

import pytest

from hwgov.vcad import zk_vcad as zk

PERIOD = (1_790_000_000, 1_790_000_000 + 14 * zk.SECONDS_PER_DAY)
CYCLES = 14 * zk.SECONDS_PER_DAY * 1_000_000_000  # one fortnight at 1 GHz
LAG_DAYS = 30
CLUSTERS = ("cluster-a", "cluster-b", "cluster-c")
CONTEXT = b"hwgov-test/biweekly-2026-09-21"


def secret(role: str, index: int) -> bytes:
    return hashlib.sha256(f"hwgov-test:{role}:{index}".encode()).digest()


@dataclass(frozen=True)
class Chip:
    seed: bytes
    cap: int
    active: int
    idle: int
    executions: int


def fleet() -> list[Chip]:
    """Four chips per cluster; cluster c is a mature-node array that idles more."""
    chips = []
    for c, _name in enumerate(CLUSTERS):
        for k in range(4):
            n = 4 * c + k
            active = CYCLES // 100 * (55 + 10 * c + k)
            stalled = CYCLES // 1000 * k
            chips.append(
                Chip(secret("chip", n), active // 100 * (25 + 5 * k), active, CYCLES - active - stalled, 2)
            )
    return chips


def period_receipts(chips: list[Chip]) -> list[zk.Issued]:
    return [
        zk.issue_period(c.seed, *PERIOD, cap=c.cap, active=c.active, idle=c.idle, exec_count=c.executions)
        for c in chips
    ]


def quota_docs(
    chips: list[Chip], *, quota_delta: int = 0, receipts: list[zk.Issued] | None = None
) -> tuple[str, str]:
    capacity = CYCLES * len(chips)
    return zk.quota_statement(
        CONTEXT,
        PERIOD,
        [zk.public_key(c.seed) for c in chips],
        receipts if receipts is not None else period_receipts(chips),
        quota=sum(c.cap for c in chips) + quota_delta,
        capacity=capacity,
        tolerance=capacity // 100,
        bits=64,
    )


def lag_docs(chips: list[Chip], young: bool = False, withhold: int | None = None) -> tuple[str, str]:
    """Statement 2 over ``chips``; ``withhold`` leaves that chip out entirely (its period receipt and every
    execution it recorded) while the registry still names it."""
    notary = secret("notary", 0)
    ages = [LAG_DAYS + 3, LAG_DAYS + 40, LAG_DAYS - 1 if young else LAG_DAYS + 1]
    digests = [hashlib.sha256(f"checkpoint-{j}".encode()).digest() for j in range(len(ages))]
    checkpoints = [
        zk.issue_checkpoint(notary, d, PERIOD[0] - age * zk.SECONDS_PER_DAY)
        for d, age in zip(digests, ages, strict=True)
    ]
    executions = []
    for i, c in enumerate(chips):
        if i == withhold:
            continue
        for s in range(c.executions):
            link = (i + s) % len(digests)
            epoch = PERIOD[0] + 600 * (s + 1) + i
            executions.append(
                zk.issue_exec(
                    c.seed, period_start=PERIOD[0], seq=s, epoch=epoch, digest=digests[link], link=link
                )
            )
    reporting = [c for i, c in enumerate(chips) if i != withhold]
    return zk.lag_statement(
        CONTEXT,
        PERIOD,
        registry=[zk.public_key(c.seed) for c in chips],
        notaries=[zk.public_key(notary)],
        checkpoints=checkpoints,
        period_receipts=period_receipts(reporting),
        executions=executions,
        lag_days=LAG_DAYS,
        bits=40,
    )


@pytest.fixture(scope="module")
def chips() -> list[Chip]:
    return fleet()


def test_valid_witnesses_prove_and_verify_within_budget(chips: list[Chip], tmp_path: Path) -> None:
    statement, witness = quota_docs(chips)
    run = zk.prove(statement, witness, tmp_path / "quota.proof")
    assert run.ok and run.proof_bytes == zk.quota_proof_bytes(64)
    check = zk.verify(statement, tmp_path / "quota.proof")
    assert check.ok, check.message
    assert run.millis < 10_000 and check.millis < 5_000  # budgets (release build; measured ~0.1 s / 0.06 s)
    statement, witness = lag_docs(chips)
    run = zk.prove(statement, witness, tmp_path / "lag.proof")
    assert run.ok and run.proof_bytes == zk.lag_proof_bytes(40, 24)
    check = zk.verify(statement, tmp_path / "lag.proof")
    assert check.ok, check.message
    assert run.millis < 30_000 and check.millis < 15_000


def test_one_cycle_quota_overflow_deterministically_fails(chips: list[Chip], tmp_path: Path) -> None:
    statement, witness = quota_docs(chips, quota_delta=-1)
    refused = zk.prove(statement, witness, tmp_path / "honest.proof")
    assert not refused.ok and "exceed capabilities_quota_cycles" in refused.message
    forged = zk.prove(statement, witness, tmp_path / "forged.proof", forge=True)
    assert forged.ok  # the cheating prover always outputs something ...
    for seed in (b"\x01" * 32, b"\x02" * 32):  # ... and it never verifies, whatever its randomness
        zk.prove(statement, witness, tmp_path / "forged.proof", seed=seed, forge=True)
        result = zk.verify(statement, tmp_path / "forged.proof")
        assert not result.ok and "capabilities quota" in result.message


def test_forged_hardware_receipts_fail(chips: list[Chip], tmp_path: Path) -> None:
    receipts = period_receipts(chips)
    statement, witness = quota_docs(chips, receipts=receipts)
    assert zk.prove(statement, witness, tmp_path / "good.proof").ok
    # (a) a receipt issued by a key outside the registry, claiming fewer capabilities cycles
    impostor = zk.issue_period(secret("impostor", 0), *PERIOD, cap=0, active=1, idle=CYCLES - 1, exec_count=2)
    forged = [*receipts[:5], impostor, *receipts[6:]]
    statement_a, _ = quota_docs(chips, receipts=forged)
    result = zk.verify(statement_a, tmp_path / "good.proof")
    assert not result.ok and "not in the registry" in result.message
    # (b) a genuine receipt altered after signing: its capabilities commitment swapped for its idle one
    fields = receipts[3].record.split(" ")
    fields[4] = fields[6]
    altered = [*receipts[:3], zk.Issued(" ".join(fields), receipts[3].opening), *receipts[4:]]
    statement_b, _ = quota_docs(chips, receipts=altered)
    result = zk.verify(statement_b, tmp_path / "good.proof")
    assert not result.ok and "signature does not verify" in result.message
    # (c) a withheld receipt
    statement_c, _ = quota_docs(chips, receipts=receipts[:-1])
    result = zk.verify(statement_c, tmp_path / "good.proof")
    assert not result.ok and "incomplete" in result.message


def test_checkpoint_younger_than_the_lag_deterministically_fails(chips: list[Chip], tmp_path: Path) -> None:
    statement, witness = lag_docs(chips, young=True)
    refused = zk.prove(statement, witness, tmp_path / "honest.proof")
    assert not refused.ok and "less than deployment_lag_days" in refused.message
    zk.prove(statement, witness, tmp_path / "forged.proof", forge=True)
    result = zk.verify(statement, tmp_path / "forged.proof")
    assert not result.ok and "deployment lag" in result.message


def test_a_withheld_chip_fails_statement_2(chips: list[Chip], tmp_path: Path) -> None:
    """A whole chip left out - its period receipt and every execution it recorded - is refused, although every
    execution still disclosed is compliant; the registry names every chip that must report."""
    statement, witness = lag_docs(chips, withhold=3)
    refused = zk.prove(statement, witness, tmp_path / "withheld.proof")
    assert not refused.ok and "withheld chip" in refused.message
    full_statement, full_witness = lag_docs(chips)
    assert zk.prove(full_statement, full_witness, tmp_path / "full.proof").ok
    result = zk.verify(statement, tmp_path / "full.proof")
    assert not result.ok and "withheld chip" in result.message


def test_the_verifier_reads_no_counter_value(chips: list[Chip], tmp_path: Path) -> None:
    statement, witness = quota_docs(chips)
    assert zk.prove(statement, witness, tmp_path / "q.proof").ok
    public = statement + (tmp_path / "q.proof").read_text(encoding="ascii")
    for c in chips:
        for value in (c.cap, c.active, c.idle):
            assert str(value) not in public
            assert value.to_bytes(8, "little").hex() not in public
    assert any(str(c.cap) in witness for c in chips)  # only the operator's witness holds them


def test_benchmarks_measure_prover_verifier_and_size() -> None:
    rows = {
        b.statement: b
        for b in zk.bench(chips=12, executions_per_chip=2, quota_bits=64, lag_bits=40, repeats=3)
    }
    assert rows["quota"].proof_bytes == zk.quota_proof_bytes(64)
    assert rows["lag"].proof_bytes == zk.lag_proof_bytes(40, rows["lag"].items)
    for b in rows.values():
        assert 0 < b.verify_ms <= b.prove_ms * 4  # verification is not slower than a few proofs
