"""MIRI26 Article V registry, Appendix D staged consolidation and 700 W power screening."""

from __future__ import annotations

import hashlib
from fractions import Fraction

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.treaty.registry import (
    ChipEntry,
    ChipRegistry,
    ChipStatus,
    ConsolidationSchedule,
    Transfer,
    approve_transfer,
    certify_destruction,
    power_screen,
)
from hwgov.wire import public_bytes

CTB = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"hwgov-test:ctb").digest())


def _registry(day: int = 30) -> ChipRegistry:
    reg = ChipRegistry(public_bytes(CTB))
    chips = [ChipEntry(f"SN{i:04d}", "H100-SXM", Fraction(1), "dc-alpha", "pod-1") for i in range(24)]
    reg.register(day, chips, ["dc-alpha", "dc-beta"])
    return reg


def test_baseline_and_update_deadlines() -> None:
    assert not _registry(120).findings
    late = _registry(121)
    assert late.findings and "121" in late.findings[0].detail
    reg = _registry(30)
    assert reg.overdue(120) == []
    assert reg.overdue(121) and "91 days" in reg.overdue(121)[0].detail
    assert ChipRegistry(public_bytes(CTB)).overdue(121)


def test_staged_consolidation_schedule_and_article_v3_bound() -> None:
    staged = ConsolidationSchedule(article_v3_bound_days=None)
    assert [staged.deadline(Fraction(h)) for h in (20_000, 5_000, 500, 50, 16)] == [1, 10, 100, 730, None]
    bounded = ConsolidationSchedule()
    assert [bounded.deadline(Fraction(h)) for h in (20_000, 5_000, 500, 50)] == [1, 10, 100, 120]
    reg = _registry()
    clusters = [
        ("big", Fraction(12_000), "warehouse"),
        ("small", Fraction(40), "lab"),
        ("ok", Fraction(900), "dc-beta"),
    ]
    assert [f.detail.split()[1] for f in reg.consolidation_findings(11, clusters)] == ["big"]
    assert {f.detail.split()[1] for f in reg.consolidation_findings(121, clusters)} == {"big", "small"}


def test_transfers_need_notice_and_ctb_approval() -> None:
    reg = _registry()
    short = Transfer(1, ("SN0001",), "dc-beta", notified_day=40, planned_day=50, emergency=False)
    assert reg.notify_transfer(short)  # 10 days' notice < 14
    planned = Transfer(2, ("SN0001", "SN0002"), "dc-beta", notified_day=40, planned_day=54, emergency=False)
    assert reg.notify_transfer(planned) == []
    assert reg.execute_transfer(2, 54)  # no approval yet
    assert not reg.record_approval(2, approve_transfer(Ed25519PrivateKey.generate(), planned))
    assert reg.record_approval(2, approve_transfer(CTB, planned))
    assert reg.execute_transfer(2, 53)  # before the notified date
    assert reg.execute_transfer(2, 54) == []
    assert reg.chips["SN0001"].facility == "dc-beta" and reg.chips["SN0001"].status == ChipStatus.ACTIVE
    emergency = Transfer(
        3, ("SN0003",), "dc-beta", notified_day=60, planned_day=60, emergency=True, notified_hours_after=30
    )
    assert reg.notify_transfer(emergency) == []
    assert reg.execute_transfer(3, 60) == []
    assert any("30 h" in f.detail for f in reg.findings) and any(
        "awaiting CTB" in f.detail for f in reg.findings
    )
    assert reg.notify_transfer(Transfer(4, ("SN9999",), "x", 1, 30, False))  # unregistered chip


def test_decommissioned_chips_stay_functional_until_certified_destruction() -> None:
    reg = _registry()
    reg.decommission("SN0005")
    assert reg.functional_h100e("dc-alpha") == 24
    forged = certify_destruction(Ed25519PrivateKey.generate(), ["SN0005"], "dc-alpha", 70, "shredding")
    assert reg.destroy(forged) and reg.functional_h100e() == 24
    wrong_site = certify_destruction(CTB, ["SN0006"], "dc-beta", 70, "shredding")
    assert reg.destroy(wrong_site) and reg.chips["SN0006"].status == ChipStatus.ACTIVE
    assert reg.destroy(certify_destruction(CTB, ["SN0005"], "dc-alpha", 70, "shredding")) == []
    assert reg.functional_h100e() == 23 and reg.chips["SN0005"].status == ChipStatus.DESTROYED


def test_power_screening_flags_undeclared_chips() -> None:
    honest = power_screen(
        "dc",
        metered_kw=Fraction(24 * 700 * 12, 10_000),
        registered_h100e=Fraction(24),
        pue=Fraction(12, 10),
        tolerance=Fraction(1, 5),
    )
    assert not honest.suspicious and honest.undeclared_h100e_estimate == 0
    hidden = power_screen(
        "dc",
        metered_kw=Fraction(1_000) * Fraction(12, 10) * Fraction(7, 10),
        registered_h100e=Fraction(600),
        pue=Fraction(12, 10),
        tolerance=Fraction(1, 5),
    )
    assert (
        hidden.suspicious and hidden.undeclared_h100e_estimate == 400
    )  # 1,000 H100s drawing, 600 registered
    with pytest.raises(ValueError, match="PUE"):
        power_screen(
            "dc",
            metered_kw=Fraction(1),
            registered_h100e=Fraction(1),
            pue=Fraction(1, 2),
            tolerance=Fraction(0),
        )
