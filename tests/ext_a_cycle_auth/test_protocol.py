"""Python reference of the Annex C protocol: lease constraints, issuer profiles, anti-replay, receipts."""

from __future__ import annotations

import hashlib
import random

import pytest

from hwgov.annexc.golden import DeviceIdentity, golden_key
from hwgov.annexc.lease import (
    CTX_LEASE,
    CTX_RECEIPT,
    Lease,
    LeaseAuthority,
    LeaseError,
    Receipt,
    ReplayWindow,
    SuspensionOrder,
    gate_key,
    gate_message,
    open_gate_message,
    receipt_delta,
    sign_quorum,
    telemetry_key,
    verify_lease,
    verify_receipt_signature,
)
from hwgov.annexc.schema import EnforcementMode, KeyProfile, LagPolicy, SuspensionArticle
from hwgov.wire import public_bytes, sign

CHIP = hashlib.sha256(b"chip").digest()
NOT_AFTER = 1_000_000


def _vcad(**kw: int) -> Lease:
    fields = {"cycles": 100, "quota": 10, "mask": 0x21, "not_after": NOT_AFTER}
    fields.update(kw)
    return Lease(
        CHIP,
        1,
        KeyProfile.INTERNATIONAL_AGENCY,
        EnforcementMode.VCAD_QUOTA_GATED,
        fields["mask"],
        LagPolicy.NONE,
        fields["cycles"],
        fields["quota"],
        bytes(32),
        1,
        1,
        fields["not_after"],
    )


def test_lease_constraints() -> None:
    _vcad().validate()
    for bad in (_vcad(quota=101), _vcad(cycles=0, quota=0), _vcad(not_after=0), _vcad(not_after=2**64)):
        with pytest.raises(LeaseError):
            bad.validate()
    mode1 = Lease.annex_c(CHIP, 1, 10, KeyProfile.DOMESTIC_STATE, not_after=NOT_AFTER)
    mode1.validate()
    noncanonical = Lease(
        CHIP,
        1,
        KeyProfile.DOMESTIC_STATE,
        EnforcementMode.ANNEX_C_CYCLE_LEASE,
        0x0F,
        LagPolicy.NONE,
        10,
        10,
        bytes(32),
        1,
        1,
        NOT_AFTER,
    )
    with pytest.raises(LeaseError, match="canonical"):
        noncanonical.body()
    legacy = Lease(
        CHIP,
        1,
        KeyProfile.DOMESTIC_STATE,
        EnforcementMode.LEGACY_QUORUM_BRICK,
        0xFF,
        LagPolicy.NONE,
        10,
        10,
        bytes(32),
        1,
        1,
        NOT_AFTER,
    )
    with pytest.raises(LeaseError, match="mode"):
        legacy.validate()
    with pytest.raises(LeaseError):
        Lease.parse(_vcad().body()[:-1])
    # Every lease has a validity end, and every suspension order a revocation floor.
    timeless = bytearray(_vcad().body())
    timeless[-8:] = bytes(8)
    with pytest.raises(LeaseError, match="not_after"):
        Lease.parse(bytes(timeless))
    with pytest.raises(LeaseError, match="min_authorization_id"):
        SuspensionOrder(CHIP, 1, SuspensionArticle.ART_8_EMERGENCY, 5, bytes(32), 0).body()


def test_profiles_and_quorum() -> None:
    parties = [golden_key(f"p{i}") for i in range(3)]
    authority = LeaseAuthority(KeyProfile.MULTI_PARTY_QUORUM, tuple(public_bytes(k) for k in parties), 2)
    lease = Lease.annex_c(CHIP, 3, 50, KeyProfile.MULTI_PARTY_QUORUM, not_after=NOT_AFTER)
    assert verify_lease(sign_quorum(lease.body(), CTX_LEASE, parties, [0, 1]), authority) == lease
    with pytest.raises(LeaseError, match=r"QuorumNotMet\(1/2\)"):
        verify_lease(sign_quorum(lease.body(), CTX_LEASE, parties, [2, 2]), authority)
    # Wrong signature domain does not count.
    wrong_ctx = lease.body() + bytes([1, 0]) + sign(parties[0], b"OTHER", lease.body())
    with pytest.raises(LeaseError):
        verify_lease(wrong_ctx, authority)
    with pytest.raises(LeaseError, match="threshold 1"):
        LeaseAuthority(KeyProfile.DOMESTIC_STATE, (public_bytes(parties[0]), public_bytes(parties[1])), 2)
    state = LeaseAuthority(KeyProfile.DOMESTIC_STATE, (public_bytes(parties[0]),), 1)
    with pytest.raises(LeaseError, match="profile"):
        verify_lease(sign_quorum(lease.body(), CTX_LEASE, parties, [0]), state)
    # Gate 3 finding 18: one party listed twice would count twice towards the threshold.
    with pytest.raises(LeaseError, match="distinct"):
        LeaseAuthority(
            KeyProfile.MULTI_PARTY_QUORUM,
            (public_bytes(parties[0]), public_bytes(parties[1]), public_bytes(parties[0])),
            2,
        )


def test_enum_fields_only_take_defined_codes() -> None:
    """Gate 3 finding 18: plain ints are accepted for the enum fields, but only with a defined code."""
    for field_name, bad in (("key_profile", 9), ("lag_policy", 4)):
        lease = _vcad()
        object.__setattr__(lease, field_name, bad)  # frozen dataclass: emulate a caller passing a raw int
        with pytest.raises(LeaseError, match=field_name):
            lease.validate()


def test_gate_message_tag_is_bound_to_key_and_body() -> None:
    k1, k2 = gate_key(b"\x01" * 32, 7), gate_key(b"\x01" * 32, 8)
    assert k1 != k2 and telemetry_key(b"\x01" * 32, 7) != k1  # label and boot counter separate the keys
    msg = gate_message(_vcad().body(), k1)
    assert open_gate_message(msg, k1) == _vcad()
    with pytest.raises(LeaseError, match="tag"):
        open_gate_message(msg, k2)
    flipped = bytearray(msg)
    flipped[60] ^= 1
    with pytest.raises(LeaseError, match="tag"):
        open_gate_message(bytes(flipped), k1)


def test_replay_window_matches_a_naive_reference() -> None:
    """Accepted iff never accepted before and not more than 63 below the highest accepted ID."""
    rng = random.Random(5)
    for _ in range(20):
        window, accepted = ReplayWindow(), set[int]()
        highest = 0
        for _ in range(400):
            ident = rng.randint(0, highest + 80)
            expected = ident != 0 and ident not in accepted and (ident > highest or highest - ident < 64)
            assert window.commit(ident) == expected
            if expected:
                accepted.add(ident)
                highest = max(highest, ident)
        # A floor at or below the high-water mark changes nothing (the mark never decreases) ...
        before = [window.fresh(i) for i in range(1, highest + 2)]
        window.load_floor(highest - rng.randint(0, 5))
        assert [window.fresh(i) for i in range(1, highest + 2)] == before
        # ... and the real use: after a gate reset the restored floor makes every ID <= floor unacceptable.
        restored = ReplayWindow()
        restored.load_floor(highest)
        assert not any(restored.fresh(i) for i in range(1, highest + 1))
        assert restored.fresh(highest + 1)


def test_receipt_countersignature_and_deltas() -> None:
    device = DeviceIdentity.from_seed(hashlib.sha256(b"device").digest())
    first = Receipt(device.device_id, 1, 1, 0, bytes(32), (10, 0, 0, 0, 0, 5, 0, 0), 20, 3, 50)
    second = Receipt(device.device_id, 2, 2, 0, bytes(32), (30, 0, 0, 0, 0, 25, 0, 0), 25, 3, 120)
    signature = sign(device.attest_key, CTX_RECEIPT, second.body())
    assert verify_receipt_signature(device.attest_public, second.body(), signature) == second
    with pytest.raises(LeaseError, match="countersignature"):
        verify_receipt_signature(device.attest_public, first.body(), signature)
    # A receipt naming another chip is refused even with a valid countersignature: the chip ID is the
    # device ID derived from the countersigning attestation key (Gate 3 finding 15).
    other = Receipt(
        hashlib.sha256(b"other").digest(), 2, 2, 0, bytes(32), (30, 0, 0, 0, 0, 25, 0, 0), 25, 3, 120
    )
    other_sig = sign(device.attest_key, CTX_RECEIPT, other.body())
    with pytest.raises(LeaseError, match="device ID"):
        verify_receipt_signature(device.attest_public, other.body(), other_sig)
    delta = receipt_delta(first, second)
    assert delta.active_cycles[0] == 20 and delta.active_cycles[5] == 20 and delta.total_cycles == 70
    assert delta.authorization_id == 2 and delta.same_checkpoint
    with pytest.raises(LeaseError, match="sequence"):
        receipt_delta(second, first)
    rolled_back = Receipt(device.device_id, 2, 3, 0, bytes(32), (29, 0, 0, 0, 0, 25, 0, 0), 25, 3, 130)
    with pytest.raises(LeaseError, match="decreased"):
        receipt_delta(second, rolled_back)
    with pytest.raises(LeaseError, match="exceed"):
        Receipt(device.device_id, 1, 1, 0, bytes(32), (40, 0, 0, 0, 0, 5, 0, 0), 20, 3, 50).check_partition()
