"""Rust guarantee-processor firmware in the Annex C modes, driven from Python (Mode Reconciliation Matrix).

Python signs every ACL1 lease and SUS1 order itself; the firmware must verify them and produce ACG1 messages
that match Python's HMAC bit for bit. Checklist items: #10 (firmware half: exact cycles, replay, wrong chip,
renewal; the anti-replay window, ruleset floor and order IDs survive power cycles; write-ahead commits), #11
(firmware half: suspension reversible, tamper irreversible + firmware wipe + fuse; a suspension voids every
lease issued before it, across power cycles), #19 (firmware mirror of quota / mask / lag), #20 (u128 tiers
at 10^24 through the simulator).
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from hwgov.annexc.lease import Lease, gate_message, mask_of, open_gate_message
from hwgov.annexc.schema import EnforcementMode, KeyProfile, LagPolicy, SuspensionArticle, WorkloadClass
from tests.ext_a_cycle_auth.lease_harness import LeaseFirmware
from tests.m2_flexheg.fw_harness import Authorities, FirmwareSim

pytestmark = pytest.mark.firmware

T0 = 1_000
EXT, CAP, SAFETY = (
    int(WorkloadClass.EXTERNAL_INFERENCE),
    int(WorkloadClass.CAPABILITIES_RND),
    int(WorkloadClass.NON_CAP_SAFETY_RND),
)
CLEARED = b"\xcc" * 32
YOUNG = b"\x11" * 32
MODE1, MODE2 = EnforcementMode.ANNEX_C_CYCLE_LEASE, EnforcementMode.VCAD_QUOTA_GATED


def _device(mode: EnforcementMode, profile: KeyProfile) -> LeaseFirmware:
    fw = LeaseFirmware(Authorities(), mode, profile)
    assert fw.config_reply == "OK"
    fw.provision_device()
    assert fw.cmd(f"TIME {T0}") == "OK"
    return fw


@pytest.fixture
def domestic() -> Iterator[LeaseFirmware]:
    fw = _device(MODE1, KeyProfile.DOMESTIC_STATE)
    yield fw
    fw.close()


@pytest.fixture
def vcad() -> Iterator[LeaseFirmware]:
    fw = _device(MODE2, KeyProfile.INTERNATIONAL_AGENCY)
    yield fw
    fw.close()


# --- Mode Reconciliation Matrix ----------------------------------------------------------------------------


def test_legacy_device_refuses_every_lease_command() -> None:
    fw = FirmwareSim(Authorities())
    try:
        fw.bring_up(T0)  # the original quorum-heartbeat device
        assert fw.status()["mode"] == "0"
        assert fw.cmd("LEASE " + "00" * 110) == "ERR WrongMode"
        assert fw.cmd("RUN class=0 ckpt=" + "00" * 32 + " cycles=1") == "ERR WrongMode"
        assert fw.cmd("SUSPEND " + "00" * 90) == "ERR WrongMode"
        assert fw.status()["state"] == "Operational"
    finally:
        fw.close()


def test_lease_device_refuses_heartbeats_licences_and_flop_metering(domestic: LeaseFirmware) -> None:
    assert domestic.send_heartbeat(T0) == "ERR WrongMode"
    nonce, _, _ = domestic.snapshot()
    licence = domestic.license_message(domestic.device_id, T0, nonce, b"\x11" * 32)
    assert domestic.send_license(licence) == "ERR WrongMode"
    assert domestic.cmd("CONSUME 1") == "ERR WrongMode"
    assert domestic.status()["deadline"] == "none"  # no heartbeat deadline is ever armed: no brick-on-lapse


def test_lease_mode_requires_a_lease_authority() -> None:
    fw = FirmwareSim(Authorities(), extra_config="mode=1")
    try:
        assert fw.config_reply == "ERR Malformed"  # lease keys missing
    finally:
        fw.close()


# --- #10 exact cycles, replay, wrong chip, renewal ---------------------------------------------------------


def test_lease_grants_exactly_n_cycles_then_suspends_reversibly(domestic: LeaseFirmware) -> None:
    lease = domestic.lease(25)
    reply = domestic.fields(domestic.send_lease(lease))
    assert reply["auth_id"] == "1" and reply["remaining"] == "25"
    # The firmware's ACG1 message is exactly Python's HMAC under the gate key it hands to silicon.
    k_gate = bytes.fromhex(domestic.fields(domestic.cmd("GATEKEY"))["key"])
    assert bytes.fromhex(reply["gate"]) == gate_message(lease.body(), k_gate)
    assert open_gate_message(bytes.fromhex(reply["gate"]), k_gate) == lease
    status = domestic.status()
    assert status["state"] == "Operational" and status["interlock"] == "1"
    # Mode 1 is canonical (quota = cycles); serving does not draw on the capabilities quota.
    assert domestic.fields(domestic.run(EXT, 30)) == {
        "executed": "25",
        "elapsed": "25",
        "remaining": "0",
        "quota": "25",
    }
    status = domestic.status()
    assert status["state"] == "Suspended" and status["zeroized"] == "0" and status["interlock"] == "0"
    assert domestic.run(EXT, 1) == "ERR NotAuthorized"  # zero trailing cycles
    assert domestic.send_lease(domestic.lease(7)).startswith("OK")  # renewal recovers
    assert domestic.fields(domestic.run(EXT, 100))["executed"] == "7"


def test_lease_rejections(domestic: LeaseFirmware) -> None:
    assert domestic.send_lease(domestic.lease(10, auth_id=5)).startswith("OK")
    assert domestic.send_lease(domestic.lease(10, auth_id=5)) == "ERR Replay"
    assert domestic.send_lease(domestic.lease(10, auth_id=6, chip=b"\x00" * 32)) == "ERR WrongDevice"
    assert (
        domestic.send_lease(domestic.lease(10, auth_id=7, profile=KeyProfile.INTERNATIONAL_AGENCY))
        == "ERR WrongProfile"
    )
    assert domestic.send_lease(domestic.lease(10, auth_id=8), signers=[]) == "ERR QuorumNotMet(0/1)"
    assert domestic.send_lease(domestic.lease(10, auth_id=9, min_fw=9)) == "ERR Rollback"
    assert domestic.send_lease(domestic.lease(10, auth_id=10, ruleset=3)).startswith("OK")
    assert (
        domestic.send_lease(domestic.lease(10, auth_id=11, ruleset=2)) == "ERR Rollback"
    )  # ruleset rollback
    # A correctly signed body that violates the protocol (quota above cycles) is refused on content.
    bad = bytearray(domestic.lease(10, auth_id=12, ruleset=3).body())
    bad[56:64] = (11).to_bytes(8, "big")
    assert domestic.send_lease(bytes(bad)) == "ERR BadLease"
    assert domestic.status()["log_ok"] == "1"


def test_multi_party_quorum_profile_needs_two_distinct_parties() -> None:
    fw = _device(MODE1, KeyProfile.MULTI_PARTY_QUORUM)
    try:
        assert fw.send_lease(fw.lease(10, auth_id=1), signers=[0]) == "ERR QuorumNotMet(1/2)"
        assert fw.send_lease(fw.lease(10, auth_id=1), signers=[1, 1]) == "ERR QuorumNotMet(1/2)"
        assert fw.send_lease(fw.lease(10, auth_id=1), signers=[0, 2]).startswith("OK")
        # The mutual killswitch: if one party stops co-signing, no renewal can ever be issued.
        fw.run(EXT, 10)
        assert fw.send_lease(fw.lease(10, auth_id=2), signers=[2]) == "ERR QuorumNotMet(1/2)"
        assert fw.status()["state"] == "Suspended"
    finally:
        fw.close()


# --- #11 reversible suspension vs irreversible tamper ------------------------------------------------------


def test_suspension_is_reversible_and_tamper_is_not(domestic: LeaseFirmware) -> None:
    assert domestic.send_lease(domestic.lease(1_000)).startswith("OK")
    assert domestic.send_suspension(SuspensionArticle.ART_8_EMERGENCY) == "OK order_id=1 article=8"
    status = domestic.status()
    assert status["state"] == "Suspended" and status["suspended"] == "1" and status["zeroized"] == "0"
    assert status["fuse_burned"] == "0" and status["fw_wiped"] == "0"
    assert domestic.run(EXT, 1) == "ERR NotAuthorized"
    assert domestic.send_suspension(SuspensionArticle.ART_6_ENFORCEMENT, order_id=1) == "ERR Replay"
    assert domestic.send_lease(domestic.lease(50)).startswith("OK")  # FLI Art. 6.3: lifted by a fresh lease
    assert domestic.status()["state"] == "Operational" and domestic.status()["suspended"] == "0"
    domestic.cmd("SENSORS mesh=0 lid=1 light=1 temp_mc=35000 volt_mv=850 battery_mv=3600 main=1")
    status = domestic.fields(domestic.cmd("TICK"))
    assert status["state"] == "Bricked" and status["zeroized"] == "1"
    assert status["fw_wiped"] == "1" and status["fuse_burned"] == "1"
    assert domestic.send_lease(domestic.lease(50)) == "ERR Bricked"
    assert domestic.cmd("GATEKEY") == "ERR Bricked"


def test_heartbeat_absence_never_bricks_a_lease_device(domestic: LeaseFirmware) -> None:
    assert domestic.send_lease(domestic.lease(10)).startswith("OK")
    for now in (T0 + 10_000, T0 + 10**6):
        assert domestic.cmd(f"TIME {now}") == "OK"
        assert domestic.fields(domestic.cmd("TICK"))["state"] == "Operational"


# --- Gate 3 findings 2-3: persisted anti-replay and suspension state, validity end, revocation ------------


def test_power_cycle_never_revives_a_consumed_lease_or_an_old_ruleset(domestic: LeaseFirmware) -> None:
    """Finding 2: the anti-replay window, the ruleset floor and the gate floors survive a power cycle; the
    running lease does not (fail closed: a fresh lease is needed after boot)."""
    lease = domestic.lease(10, ruleset=3)
    assert domestic.send_lease(lease).startswith("OK")
    assert domestic.fields(domestic.run(EXT, 10))["executed"] == "10"
    key_before = domestic.fields(domestic.cmd("GATEKEY"))["key"]
    domestic.power_cycle()
    status = domestic.status()
    assert (status["replay_hwm"], status["ruleset"], status["lease_auth"]) == ("1", "3", "0")
    assert status["interlock"] == "0" and status["state"] == "Provisioned"
    assert domestic.send_lease(lease) == "ERR Replay"  # the very same signed ACL1, after the power cycle
    assert domestic.send_lease(domestic.lease(10, ruleset=2)) == "ERR Rollback"
    gate = domestic.fields(domestic.cmd("GATEKEY"))
    assert (gate["floor"], gate["ruleset"]) == ("1", "3")
    assert gate["key"] != key_before  # per-boot K_gate: old ACG1 bytes no longer verify in silicon
    assert domestic.send_lease(domestic.lease(5, ruleset=3)).startswith("OK")
    assert domestic.fields(domestic.run(EXT, 9))["executed"] == "5"


def test_suspension_voids_stockpiled_leases_also_across_power_cycles(domestic: LeaseFirmware) -> None:
    """Finding 3: leases issued before a suspension order (a stockpile) can neither lift it nor run, also
    after power cycles, and the order cannot be replayed after a reboot either."""
    assert domestic.send_lease(domestic.lease(1_000)).startswith("OK")
    stockpile = [domestic.lease(1_000) for _ in range(3)]  # issued (IDs 2-4), never installed
    assert domestic.send_suspension(SuspensionArticle.ART_8_EMERGENCY) == "OK order_id=1 article=8"
    for lease in stockpile:
        assert domestic.send_lease(lease) == "ERR Revoked"
    domestic.power_cycle()
    status = domestic.status()
    assert (status["suspended"], status["min_auth"], status["gate_floor"]) == ("1", "5", "4")
    for lease in stockpile:
        assert domestic.send_lease(lease) == "ERR Revoked"
    assert domestic.send_suspension(SuspensionArticle.ART_8_EMERGENCY, order_id=1) == "ERR Replay"
    assert domestic.send_lease(domestic.lease(20)).startswith("OK")  # issued after the order: lifts it
    assert domestic.status()["suspended"] == "0"
    assert domestic.fields(domestic.run(EXT, 30))["executed"] == "20"


def test_lease_validity_end_on_the_secure_clock(domestic: LeaseFirmware) -> None:
    assert domestic.send_lease(domestic.lease(10, not_after=T0)) == "ERR Expired"  # exclusive end
    assert domestic.send_lease(domestic.lease(1_000, not_after=T0 + 60)).startswith("OK")
    assert domestic.fields(domestic.run(EXT, 100))["executed"] == "100"
    assert domestic.cmd(f"TIME {T0 + 60}") == "OK"
    status = domestic.fields(domestic.cmd("TICK"))
    assert status["state"] == "Suspended" and status["zeroized"] == "0"  # a reversible stall, not a brick
    assert domestic.run(EXT, 1) == "ERR NotAuthorized"
    assert domestic.send_lease(domestic.lease(10, not_after=T0 + 3_600)).startswith("OK")
    assert domestic.fields(domestic.run(EXT, 10))["executed"] == "10"


def test_store_failure_releases_no_gate_message_and_suspensions_fail_safe(domestic: LeaseFirmware) -> None:
    """Write-ahead: if the rollback-protected store cannot commit, no ACG1 is released and nothing changes;
    a suspension takes effect at once regardless and is persisted by the next successful commit."""
    lease = domestic.lease(10)
    assert domestic.cmd("NVFAULT") == "OK"
    assert domestic.send_lease(lease) == "ERR StorageFault"
    status = domestic.status()
    assert (status["replay_hwm"], status["interlock"], status["lease_auth"]) == ("0", "0", "0")
    assert domestic.send_lease(lease).startswith("OK")  # the same lease once the store works again
    assert domestic.cmd("NVFAULT") == "OK"
    assert domestic.send_suspension(SuspensionArticle.ART_6_ENFORCEMENT) == "ERR StorageFault"
    assert domestic.status()["suspended"] == "1" and domestic.run(EXT, 1) == "ERR NotAuthorized"
    assert domestic.send_lease(domestic.lease(10)).startswith("OK")  # this commit also persists the order
    domestic.power_cycle()
    assert domestic.send_suspension(SuspensionArticle.ART_6_ENFORCEMENT, order_id=1) == "ERR Replay"
    assert domestic.status()["min_auth"] == "2"


# --- #19 firmware mirror of quota / mask / lag -------------------------------------------------------


def test_vcad_quota_mask_and_lag_in_the_firmware_mirror(vcad: LeaseFirmware) -> None:
    mask = mask_of([WorkloadClass.EXTERNAL_INFERENCE, WorkloadClass.CAPABILITIES_RND])
    lease = vcad.lease(40, mask=mask, quota=5, lag=LagPolicy.INTERNAL_LAG, cleared=CLEARED)
    assert vcad.send_lease(lease).startswith("OK")
    assert vcad.fields(vcad.run(CAP, 3, YOUNG))["executed"] == "0"  # young checkpoint: lag blocks R&D
    assert vcad.fields(vcad.run(CAP, 10, CLEARED)) == {
        "executed": "5",
        "elapsed": "10",
        "remaining": "27",
        "quota": "0",
    }
    assert vcad.fields(vcad.run(EXT, 4, YOUNG))["executed"] == "4"  # serving continues on any checkpoint
    assert vcad.fields(vcad.run(SAFETY, 4, CLEARED))["executed"] == "0"  # masked class
    assert vcad.status()["lease_quota"] == "0"
    # A mode-1 lease cannot be installed on a VCAD device and vice versa.
    mode1 = Lease.annex_c(vcad.device_id, 99, 10, KeyProfile.INTERNATIONAL_AGENCY, not_after=vcad.valid_until)
    assert vcad.send_lease(mode1) == "ERR WrongMode"


# --- #20 u128 boundaries -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("flop", "post", "tier"),
    [
        (10**22, 0, "Unmonitored"),
        (10**22 + 1, 0, "Monitored"),
        (10**23 + 1, 1, "ProhibitedPostTraining"),
        (10**24, 0, "Monitored"),
        (10**24 + 1, 0, "Prohibited"),
        (2**127, 0, "Prohibited"),
    ],
)
def test_u128_flop_tiers_in_firmware(domestic: LeaseFirmware, flop: int, post: int, tier: str) -> None:
    assert domestic.cmd(f"FLOPTIER flop={flop} post={post}") == f"OK tier={tier}"


def test_u128_h100e_hours_in_firmware(domestic: LeaseFirmware) -> None:
    assert (
        domestic.cmd(f"H100E chip_hours={543_000 * 240} ratio_centi=233") == f"OK centi={543_000 * 240 * 233}"
    )
    assert domestic.cmd(f"H100E chip_hours={2**120} ratio_centi=1000") == "ERR Overflow"
