"""Fab attestation: hash-chained signed wafer logs (schema-validated), line reconciliation negatives, and
reproduction of HP §5.3 / fn. 52: 2400 chips per line per year -> 95 % detection of a 1 % diversion within
six months."""

from __future__ import annotations

from dataclasses import replace
from functools import partial

import jsonschema
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov import fab
from hwgov.wire import public_bytes

RECIPE = fab.DieRecipe(
    "inference-only-v1", dies_per_wafer=60, fields_per_wafer=30, pulses_per_field=(900, 1100)
)
reconcile = partial(fab.reconcile_line, fab_id="fab-A", line_id="line-3")


def _wafer(seq: int, line: str = "line-3") -> fab.WaferRecord:
    return fab.WaferRecord(
        "fab-A", line, "lot-17", seq, RECIPE.die_type, 30, 30_000 + seq, 60, 55, 5, 1_000 + seq
    )


def _line(n: int = 10) -> tuple[Ed25519PrivateKey, list[fab.SignedWaferRecord]]:
    key = Ed25519PrivateKey.generate()
    return key, fab.sign_chain(key, [_wafer(seq) for seq in range(n)])


def _evidence(wafers: int, head: str) -> fab.LineEvidence:
    """Counts for ``wafers`` honest wafers (5 rejects, 55 good each; 10 good dies kept in store)."""
    return fab.LineEvidence(
        destroyed_rejects=5 * wafers, licensed_shipments=55 * wafers - 10, inventory=10, tool_head=head
    )


def test_records_validate_against_schema_and_round_trip() -> None:
    _, records = _line(2)
    for r in records:
        doc = r.to_json()
        jsonschema.validate(doc, fab.WAFER_SCHEMA)
        assert fab.SignedWaferRecord.from_json(doc) == r
    assert records[1].record.prev == records[0].record.digest()  # hash chain
    bad = records[0].to_json() | {"extra": 1}
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bad, fab.WAFER_SCHEMA)


def test_clean_line_reconciles() -> None:
    key, records = _line()
    assert reconcile(records, public_bytes(key), RECIPE, _evidence(10, records[-1].record.digest())) == []


def test_reconciliation_catches_diversion_paths() -> None:
    key, records = _line()
    pub, head = public_bytes(key), records[-1].record.digest()
    ok = _evidence(10, head)
    # 1. a wafer never logged (sequence gap; the chain breaks there too)
    gap = reconcile(records[:4] + records[5:], pub, RECIPE, _evidence(9, head))
    assert any("gaps" in f for f in gap) and any("hash chain broken" in f for f in gap)
    # 2. dies "rejected" but not destroyed (diverted through the reject stream)
    assert any("rejects" in f for f in reconcile(records, pub, RECIPE, replace(ok, destroyed_rejects=40)))
    # 3. good dies not entered into the licence registry
    assert any("good dies" in f for f in reconcile(records, pub, RECIPE, replace(ok, licensed_shipments=520)))
    # 4. extra exposures on a wafer (pulse budget exceeded) and a tampered die count (signature breaks)
    extra = fab.sign_record(key, replace(records[3].record, laser_pulses=45_000))
    assert any("laser pulses" in f for f in reconcile([*records[:3], extra, *records[4:]], pub, RECIPE, ok))
    forged = fab.SignedWaferRecord(
        replace(records[2].record, dies_good=50, dies_rejected=10), records[2].signature
    )
    assert any(
        "bad tool signature" in f for f in reconcile([*records[:2], forged, *records[3:]], pub, RECIPE, ok)
    )
    # 5. unaccounted dies on a wafer and an unlicensed die type
    hidden = fab.sign_record(key, replace(records[5].record, dies_good=50))
    assert any("unaccounted" in f for f in reconcile([*records[:5], hidden, *records[6:]], pub, RECIPE, ok))
    other = fab.sign_record(key, replace(records[6].record, die_type="training-capable-x"))
    assert any("not licensed" in f for f in reconcile([*records[:6], other, *records[7:]], pub, RECIPE, ok))


def test_hash_chain_catches_truncation_that_sequence_checks_miss() -> None:
    # RT-15: withholding the two most recent wafers leaves a gap-free sequence and consistent counts ...
    key, records = _line()
    head = records[-1].record.digest()  # ... but inspectors read the tool's true chain head on site
    truncated = reconcile(records[:8], public_bytes(key), RECIPE, _evidence(8, head))
    assert not any("gaps" in f for f in truncated)
    assert any("chain head" in f for f in truncated)
    no_head = reconcile(records, public_bytes(key), RECIPE, replace(_evidence(10, head), tool_head=""))
    assert any("no tool chain head" in f for f in no_head)


def test_records_from_another_line_are_rejected() -> None:
    # RT-06: a correctly signed record of another line cannot be counted towards this one.
    key, records = _line()
    foreign = fab.sign_chain(key, [_wafer(10, line="line-4")], prev=records[-1].record.digest())
    findings = reconcile(
        [*records, *foreign], public_bytes(key), RECIPE, _evidence(10, records[-1].record.digest())
    )
    assert any("belongs to fab-A/line-4" in f for f in findings)


def test_sampling_reproduces_hp_footnote_52() -> None:
    six_months = 2400 // 2
    assert round(fab.detection_probability_poisson(six_months, 0.01, 0.25), 4) == 0.9502  # Pois(3)
    assert 0.95 <= fab.detection_probability(six_months, 0.01, 0.25) < 0.951  # exact binomial thinning
    assert fab.samples_needed(0.95, 0.01, 0.25) == 1197  # ~1200 = 2400 / 2
    mc = fab.monte_carlo_detection(500_000, six_months, 0.01, 0.25, trials=20_000, seed=7)
    assert abs(mc - 0.9504) < 0.006  # Monte-Carlo over a finite line (SE ~ 0.0015)
    assert fab.detection_probability(six_months, 0.001, 0.25) < 0.3  # 0.1 % diversion is much harder
