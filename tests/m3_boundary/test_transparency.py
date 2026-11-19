"""R&D transparency boundary: <= 1 MB/s signed, hash-chained export; public ledger verification."""

from __future__ import annotations

import os
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.transparency import (
    RATE_LIMIT,
    Batch,
    PublicTransparencyLedger,
    Record,
    TransparencyExporter,
    exfiltration_days,
)
from hwgov.wire import public_bytes

MS = 1_000


def _run(exporter: TransparencyExporter, ledger: PublicTransparencyLedger, offered_bps: int, seconds: int,
         chunk: int = 50_000) -> list[Batch]:  # fmt: skip
    """Offer ``offered_bps`` of records for ``seconds`` (10 ms steps), polling the exporter every step."""
    batches: list[Batch] = []
    per_step = offered_bps // 100
    for step in range(seconds * 100):
        now = step * 10 * MS
        remaining = per_step
        while remaining > 0:
            size = min(chunk, remaining)
            exporter.submit(Record("log", os.urandom(size)))
            remaining -= size
        for batch in exporter.poll(now):
            assert ledger.ingest(batch) == [], batch.seq
            batches.append(batch)
    return batches


def _pair(**kw: int) -> tuple[TransparencyExporter, PublicTransparencyLedger]:
    key = Ed25519PrivateKey.generate()
    return TransparencyExporter(key, **kw), PublicTransparencyLedger(public_bytes(key))


def test_research_records_flow_and_verify() -> None:
    exporter, ledger = _pair()
    batches = _run(exporter, ledger, offered_bps=300_000, seconds=20)
    assert exporter.violations == 0 and exporter.backlog_bytes < 300_000
    assert sum(len(r.payload) for r in ledger.records) >= 300_000 * 19
    assert ledger.seq == len(batches) and ledger.head == exporter.head


def test_exfiltration_attempt_is_capped_backpressured_and_published() -> None:
    exporter, ledger = _pair()
    batches = _run(exporter, ledger, offered_bps=10_000_000, seconds=20)  # 10x the cap, e.g. weight chunks
    exported = sum(b.wire_size for b in batches)
    assert exported <= RATE_LIMIT * 20  # bucket starts empty: <= rate * T (burst never adds on top here)
    for i in range(len(batches)):  # every window obeys burst + rate * duration (exact replay)
        for j in range(i, min(i + 40, len(batches))):
            span_s = (batches[j].t_us - batches[i].t_us) / 1e6
            assert sum(b.wire_size for b in batches[i : j + 1]) <= RATE_LIMIT * (1 + span_s)
    assert exporter.violations > 0  # back-pressure refused records ...
    assert ledger.published_refusals > 100_000_000  # ... and the refusals are themselves public
    assert round(exfiltration_days(812e9), 1) == 9.4  # Llama-405B-sized weights take >= 9.4 days


def test_ledger_detects_tampering_gaps_reordering_and_forgery() -> None:
    exporter, ledger = _pair()
    batches = _run(exporter, ledger, offered_bps=200_000, seconds=3)
    assert len(batches) >= 4
    fresh = PublicTransparencyLedger(ledger.key)
    assert fresh.ingest(batches[0]) == []
    tampered = replace(batches[1], records=(Record("log", b"edited"), *batches[1].records[1:]))
    assert "bad signature" in fresh.ingest(tampered)
    assert any("sequence gap" in p for p in fresh.ingest(batches[2]))  # batch 1 withheld
    assert fresh.ingest(batches[1]) == []
    forged = replace(batches[2], signature=Ed25519PrivateKey.generate().sign(batches[2].body()))
    assert "bad signature" in fresh.ingest(forged)


def test_exporter_that_ignores_the_cap_is_caught_from_its_own_signatures() -> None:
    key = Ed25519PrivateKey.generate()
    rogue = TransparencyExporter(key, burst=4 * RATE_LIMIT)  # e.g. firmware patched to a 4 MB burst
    ledger = PublicTransparencyLedger(public_bytes(key))  # the treaty ledger replays the agreed 1 MB burst
    for _ in range(60):
        rogue.submit(Record("weights", os.urandom(60_000)))
    problems = [p for b in rogue.poll(4_000 * MS) for p in ledger.ingest(b)]
    assert any("rate limit exceeded" in p for p in problems)


def test_policy_validation() -> None:
    key = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="treaty cap"):
        TransparencyExporter(key, rate=2 * RATE_LIMIT)
    exporter = TransparencyExporter(key)
    with pytest.raises(ValueError, match="chunk"):
        exporter.submit(Record("blob", bytes(exporter.max_record_bytes)))
