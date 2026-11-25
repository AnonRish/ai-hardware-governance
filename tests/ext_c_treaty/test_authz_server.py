"""Adversarial #14 (whitelist, tax and suspension gate) and #19 (reallocation dial, disclosure and lag gate).

#14: an unwhitelisted 10^22-10^24 training script, a missing or stale six-month certificate, a missing or
sub-5 % tax attestation, missing inspector approvals or an active suspension each block Annex C renewal.
#19: a capabilities cap breach, a lapsed biweekly disclosure or a checkpoint younger than the lag blocks
capabilities leases while leases restricted to verified external inference are still granted; the
authority, not the requester, chooses the cleared checkpoint.
Gate 3 findings 3-5: leases expire, are issued at most once per chip per renewal interval and name the
registered device ID; suspension orders void every earlier lease; the pool cannot be pumped faster than
wall-clock time.
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import replace
from fractions import Fraction
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.annexc.authz_server import AuthorizationServer, Grant, LeaseRequest, Refusal
from hwgov.annexc.lease import LeaseAuthority, mask_of, verify_lease, verify_suspension
from hwgov.annexc.schema import EnforcementMode, KeyProfile, LagPolicy, SuspensionArticle, WorkloadClass
from hwgov.perimeter.deployment_lag import (
    CheckpointRecord,
    CheckpointRegistry,
    lag_allows,
    register_checkpoint,
)
from hwgov.treaty.compliance import (
    AnnexARiskFlag,
    DisclosureRecord,
    EligibilityPolicy,
    ProviderStanding,
    RiskFinding,
    attest_tax,
    issue_certificate,
)
from hwgov.treaty.flop_tiers import InspectorApproval, RunDeclaration
from hwgov.treaty.registry import ChipEntry, ChipRegistry
from hwgov.treaty.whitelist import verify_training_code
from hwgov.wire import public_bytes

DAY = 400
TAX_YEAR = 2027
SECONDS_PER_DAY = 86_400
T = DAY * SECONDS_PER_DAY  # the issuing clock at the start of DAY
EXT_ONLY = mask_of([WorkloadClass.EXTERNAL_INFERENCE, WorkloadClass.SAFEGUARD_MONITOR])
WITH_CAP = mask_of([WorkloadClass.EXTERNAL_INFERENCE, WorkloadClass.CAPABILITIES_RND])
MODE2 = EnforcementMode.VCAD_QUOTA_GATED


def _key(label: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"hwgov-test:{label}".encode()).digest())


AGENCY, EVALUATOR, TAX, CTB, AUDITOR = (
    _key(k) for k in ("agency", "evaluator", "tax", "ctb", "ckpt-auditor")
)
AUTHORITY = LeaseAuthority(KeyProfile.INTERNATIONAL_AGENCY, (public_bytes(AGENCY),), 1)
CHIP = hashlib.sha256(b"chip-0").digest()
CLEAN_SCRIPT = "import torch\nfrom torch.optim import AdamW\nopt = AdamW(params)\n"


def _standing(**overrides: Any) -> ProviderStanding:
    base = ProviderStanding(
        "lab-a",
        issue_certificate(EVALUATOR, "lab-a", "licensed-evaluator-1", DAY - 30),
        attest_tax(TAX, "lab-a", TAX_YEAR, 500),
        DisclosureRecord("lab-a", DAY - 3, 3),
    )
    return replace(base, **overrides)


def _checkpoints() -> CheckpointRegistry:
    reg = CheckpointRegistry(public_bytes(AUDITOR))
    for label, created_day in (("ckpt-old", 100), ("ckpt-young", DAY - 30)):
        record = CheckpointRecord(
            hashlib.sha256(label.encode()).digest(),
            created_day * SECONDS_PER_DAY,
            bytes(32) if label == "ckpt-old" else hashlib.sha256(b"ckpt-old").digest(),
        )
        reg.add(record, register_checkpoint(AUDITOR, record))
    return reg


def _server(**kwargs: Any) -> AuthorizationServer:
    registry = ChipRegistry(public_bytes(CTB))
    registry.register(
        20,
        [
            ChipEntry("SN0", "H100-SXM", Fraction(1), "dc-1", "pod-1", device_id=CHIP),
            ChipEntry("SN1", "H100-SXM", Fraction(1), "dc-1", "pod-1"),  # registered without a device ID
        ],
        ["dc-1"],
    )
    policy = EligibilityPolicy(frozenset({public_bytes(EVALUATOR)}), frozenset({public_bytes(TAX)}), 3)
    server = AuthorizationServer(KeyProfile.INTERNATIONAL_AGENCY, [AGENCY], [0], registry, policy, **kwargs)
    server.chip_owner["SN0"] = server.chip_owner["SN1"] = "lab-a"
    return server


def _request(**overrides: Any) -> LeaseRequest:
    base = LeaseRequest("lab-a", "SN0", MODE2, 1_000_000, workload_mask=EXT_ONLY)
    return replace(base, **overrides)


def _run(flop: int, approvals_from: tuple[str, ...] = ("US", "PRC")) -> dict[str, object]:
    run = RunDeclaration("run-7", flop, flop, False, False, b"c" * 32, b"d" * 32, True)
    approvals = tuple(InspectorApproval(p, "run-7", True, True, True) for p in approvals_from)
    return {"run": run, "approvals": approvals}


def test_compliant_provider_gets_verifiable_leases_with_fresh_ids() -> None:
    server = _server()
    interval = server.renewal_seconds()
    first = server.request(_request(), _standing(), DAY, TAX_YEAR, now_s=T)
    second = server.request(_request(), _standing(), DAY, TAX_YEAR, now_s=T + interval)
    assert isinstance(first, Grant) and isinstance(second, Grant)
    assert verify_lease(first.message, AUTHORITY) == first.lease
    assert second.lease.authorization_id == first.lease.authorization_id + 1
    assert first.lease.cap_quota_cycles == 0  # external-inference-only lease
    assert first.lease.target_chip_id == CHIP  # the registered device ID of SN0
    assert first.lease.not_after == T + server.params["lease_validity_seconds"].integer()


def test_leases_cannot_be_stockpiled_or_outlive_a_suspension() -> None:
    """Finding 3: one lease per chip per renewal interval, each expiring two intervals after issue, and a
    suspension order voids every lease issued before it."""
    server = _server()
    interval = server.renewal_seconds()
    assert isinstance(server.request(_request(), _standing(), DAY, TAX_YEAR, now_s=T), Grant)
    for early in (T, T + 1, T + interval - 1):
        refusal = server.request(_request(), _standing(), DAY, TAX_YEAR, now_s=early)
        assert isinstance(refusal, Refusal) and "renewal interval" in refusal.reasons[0]
    second = server.request(_request(), _standing(), DAY, TAX_YEAR, now_s=T + interval)
    assert isinstance(second, Grant) and second.lease.authorization_id == 2
    assert second.lease.not_after - (T + interval) == 2 * interval
    orders = server.suspend(
        "lab-a",
        [CHIP],
        article=SuspensionArticle.ART_6_ENFORCEMENT,
        day=DAY,
        issued_at=T + interval + 5,
        reason="finding",
        reason_digest=bytes(32),
    )
    order = verify_suspension(orders[0], AUTHORITY)
    assert order.min_authorization_id == 3  # leases 1 and 2 are void on the chip from now on


def test_lease_names_the_registered_device_id_never_a_requested_one() -> None:
    """Finding 4: the requester names a serial only; the lease carries the registry's device ID, and a chip
    without one (or with a duplicate) gets no lease."""
    server = _server()
    refusal = server.request(_request(chip_serial="SN1"), _standing(), DAY, TAX_YEAR)
    assert isinstance(refusal, Refusal) and any("device ID" in r for r in refusal.reasons)
    grant = server.request(_request(), _standing(), DAY, TAX_YEAR)
    assert isinstance(grant, Grant) and grant.lease.target_chip_id == CHIP
    assert server.registry.by_device_id(CHIP) is server.registry.chips["SN0"]
    server.registry.register(
        21, [ChipEntry("SN2", "H100-SXM", Fraction(1), "dc-1", None, device_id=CHIP)], []
    )
    assert "SN2" not in server.registry.chips  # a second chip claiming the same device ID is refused
    assert any("duplicate device ID" in f.detail for f in server.registry.findings)


def test_capabilities_pool_is_bounded_by_wall_clock_capacity() -> None:
    """Finding 5: extra inference-only leases in one interval are refused, so the pool's denominator grows
    with wall-clock time only; capabilities leases stay within cap x the chip's capacity."""
    server = _server()
    interval, full = server.renewal_seconds(), server.max_cycles()
    cap_leases = 0
    intervals = 40
    for i in range(intervals):
        now = T + i * interval
        if i % 5 != 4:  # inference interval: a burst trying to inflate the denominator
            burst = [
                server.request(_request(cycles=full), _standing(), DAY, TAX_YEAR, now_s=now + k)
                for k in range(4)
            ]
            assert [isinstance(g, Grant) for g in burst] == [True, False, False, False]
        else:
            wanted = _request(cycles=full, workload_mask=WITH_CAP, requested_cap_cycles=full)
            cap_leases += isinstance(server.request(wanted, _standing(), DAY, TAX_YEAR, now_s=now), Grant)
    pool = server.pools["lab-a"]
    assert pool.total_granted <= intervals * full  # never more than the chip can run in that time
    assert pool.cap_granted * 5 <= pool.total_granted and cap_leases == intervals // 5


@pytest.mark.parametrize(
    ("standing", "request_overrides", "needle"),
    [
        ({"certificate": None}, {}, "7.5"),
        ({"certificate": issue_certificate(EVALUATOR, "lab-a", "e", DAY - 183)}, {}, "six-month"),
        ({"certificate": issue_certificate(_key("unlicensed"), "lab-a", "e", DAY - 1)}, {}, "licensed"),
        ({"tax": attest_tax(TAX, "lab-a", TAX_YEAR, 499)}, {}, "500 bps"),
        ({"tax": None}, {}, "10.5"),
        ({"tax": attest_tax(TAX, "lab-a", TAX_YEAR - 1, 900)}, {}, "10.5"),
        ({"tax": attest_tax(_key("not-a-tax-office"), "lab-a", TAX_YEAR, 900)}, {}, "tax authority"),
        (
            {},
            {
                **_run(10**23),
                "whitelist": verify_training_code(
                    CLEAN_SCRIPT + "import subprocess\n", {"optimizer": "adamw"}
                ),
            },
            "IV.5",
        ),
        ({}, {**_run(10**23), "whitelist": None}, "IV.5"),
        (
            {},
            {**_run(10**24 + 1), "whitelist": verify_training_code(CLEAN_SCRIPT, {"optimizer": "adamw"})},
            "IV.1",
        ),
        (
            {},
            {
                **_run(10**22 + 1, ("US",)),
                "whitelist": verify_training_code(CLEAN_SCRIPT, {"optimizer": "adamw"}),
            },
            "IV.2(b)",
        ),
    ],
)
def test_renewal_is_blocked_by_any_missing_precondition(
    standing: dict[str, object], request_overrides: dict[str, object], needle: str
) -> None:
    refusal = _server().request(_request(**request_overrides), _standing(**standing), DAY, TAX_YEAR)
    assert isinstance(refusal, Refusal)
    assert any(needle in reason for reason in refusal.reasons), refusal.reasons


def test_whitelisted_monitored_run_with_both_approvals_is_authorized() -> None:
    request = _request(**_run(10**23), whitelist=verify_training_code(CLEAN_SCRIPT, {"optimizer": "adamw"}))
    assert isinstance(_server().request(request, _standing(), DAY, TAX_YEAR), Grant)


def test_suspensions_stall_chips_and_are_reversible() -> None:
    server = _server()
    orders = server.suspend(
        "lab-a",
        [CHIP],
        article=SuspensionArticle.ART_7_11_CERTIFICATE_SUSPENSION,
        day=DAY,
        issued_at=1_000,
        reason="dispute pending",
        reason_digest=bytes(32),
    )
    assert verify_suspension(orders[0], AUTHORITY).target_chip_id == CHIP
    refusal = server.request(_request(), _standing(), DAY, TAX_YEAR)
    assert isinstance(refusal, Refusal) and any("7.11" in r for r in refusal.reasons)
    assert server.suspensions.lift("lab-a", SuspensionArticle.ART_7_11_CERTIFICATE_SUSPENSION, DAY + 2)
    assert isinstance(server.request(_request(), _standing(), DAY + 2, TAX_YEAR), Grant)


@pytest.mark.parametrize(
    ("verified", "emergency", "article"),
    [
        (True, False, SuspensionArticle.ART_6_ENFORCEMENT),
        (False, True, SuspensionArticle.ART_8_EMERGENCY),
        (False, False, None),
    ],
)
def test_annex_a_findings_are_administrative_flags_that_drive_suspension(
    verified: bool, emergency: bool, article: SuspensionArticle | None
) -> None:
    server = _server()
    finding = RiskFinding(
        "lab-a", AnnexARiskFlag.CYBER_OFFENSIVE_AGENTS, DAY, "AG-2027-0042", verified, emergency
    )
    orders = server.act_on_finding(finding, [CHIP], issued_at=5_000)
    outcome = server.request(_request(), _standing(), DAY, TAX_YEAR)
    if article is None:  # an open, unverified case changes nothing yet
        assert orders == [] and isinstance(outcome, Grant)
        return
    assert verify_suspension(orders[0], AUTHORITY).article == article
    assert isinstance(outcome, Refusal)
    assert server.suspensions.lift("lab-a", article, DAY + 1)  # Art. 6.3: reversible once lifted
    assert isinstance(server.request(_request(), _standing(), DAY + 1, TAX_YEAR), Grant)


def test_cap_breach_blocks_capabilities_but_not_external_inference() -> None:
    server = _server()
    interval = server.renewal_seconds()
    over = server.request(
        _request(workload_mask=WITH_CAP, requested_cap_cycles=200_001), _standing(), DAY, TAX_YEAR, now_s=T
    )
    assert isinstance(over, Refusal) and "pooled cap" in over.reasons[0]
    granted = server.request(
        _request(workload_mask=WITH_CAP, requested_cap_cycles=200_000), _standing(), DAY, TAX_YEAR, now_s=T
    )
    assert isinstance(granted, Grant) and granted.lease.cap_quota_cycles == 200_000
    exhausted = server.request(
        _request(cycles=1, workload_mask=WITH_CAP, requested_cap_cycles=1),
        _standing(),
        DAY,
        TAX_YEAR,
        now_s=T + interval,
    )
    assert isinstance(exhausted, Refusal)  # floor(20 % of 1,000,001) = 200,000 cycles already granted
    assert exhausted.reasons == ("VCAD: capabilities quota exceeds the provider's pooled cap",)
    inference = server.request(_request(), _standing(), DAY, TAX_YEAR, now_s=T + interval)
    assert isinstance(inference, Grant)  # inference continues
    mode1 = server.request(
        _request(mode=EnforcementMode.ANNEX_C_CYCLE_LEASE, workload_mask=0xFF),
        _standing(),
        DAY,
        TAX_YEAR,
        now_s=T + 2 * interval,
    )
    assert isinstance(mode1, Refusal)  # an unmetered mode-1 lease would spend capabilities without a quota
    assert any("pooled cap" in r for r in mode1.reasons)


def test_pool_is_exact_over_many_small_leases() -> None:
    server = _server()
    rng = random.Random(5)
    for i in range(300):
        cycles = rng.randrange(1, 50)
        server.request(
            _request(
                cycles=cycles, workload_mask=WITH_CAP, requested_cap_cycles=rng.randrange(0, cycles + 1)
            ),
            _standing(),
            DAY,
            TAX_YEAR,
            now_s=T + i * server.renewal_seconds(),
        )
        pool = server.pools["lab-a"]
        assert pool.cap_granted * 5 <= pool.total_granted  # cap = 1/5, exact integers, never overdrawn
    assert pool.cap_granted > 0


def test_lapsed_disclosure_blocks_capabilities_but_not_external_inference() -> None:
    stale = _standing(disclosure=DisclosureRecord("lab-a", DAY - 15, 3))
    low_tier = _standing(disclosure=DisclosureRecord("lab-a", DAY - 2, 2))
    for standing in (stale, low_tier, _standing(disclosure=None)):
        server = _server()
        refusal = server.request(
            _request(workload_mask=WITH_CAP, requested_cap_cycles=10), standing, DAY, TAX_YEAR
        )
        assert isinstance(refusal, Refusal) and any(r.startswith("VCAD") for r in refusal.reasons)
        assert isinstance(server.request(_request(), standing, DAY, TAX_YEAR), Grant)
    pure_annex_c = _server(vcad_pacing=False)
    assert isinstance(
        pure_annex_c.request(_request(mode=EnforcementMode.ANNEX_C_CYCLE_LEASE), stale, DAY, TAX_YEAR), Grant
    )


def test_authority_clears_only_checkpoints_older_than_the_lag() -> None:
    old, young = hashlib.sha256(b"ckpt-old").digest(), hashlib.sha256(b"ckpt-young").digest()
    without_registry = _server().request(
        _request(lag_policy=LagPolicy.INTERNAL_LAG), _standing(), DAY, TAX_YEAR
    )
    assert isinstance(without_registry, Refusal)
    grant = _server(checkpoints=_checkpoints()).request(
        _request(workload_mask=WITH_CAP, requested_cap_cycles=10, lag_policy=LagPolicy.INTERNAL_LAG),
        _standing(),
        DAY,
        TAX_YEAR,
    )
    assert isinstance(grant, Grant) and grant.lease.cleared_ckpt_digest == old
    cleared = grant.lease.cleared_ckpt_digest
    assert not lag_allows(LagPolicy.INTERNAL_LAG, WorkloadClass.CAPABILITIES_RND, young, cleared)
    assert lag_allows(LagPolicy.INTERNAL_LAG, WorkloadClass.EXTERNAL_INFERENCE, young, cleared)
    # Day 150: no registered checkpoint is old enough yet, so the lease clears none (all-zero digest).
    standing_150 = _standing(
        certificate=issue_certificate(EVALUATOR, "lab-a", "e", 140),
        disclosure=DisclosureRecord("lab-a", 148, 3),
    )
    early = _server(checkpoints=_checkpoints()).request(
        _request(lag_policy=LagPolicy.UNIFORM_LAG), standing_150, 150, TAX_YEAR
    )
    assert isinstance(early, Grant) and early.lease.cleared_ckpt_digest == bytes(32)
    assert not lag_allows(
        LagPolicy.UNIFORM_LAG, WorkloadClass.EXTERNAL_INFERENCE, old, early.lease.cleared_ckpt_digest
    )
