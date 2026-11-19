"""FlexHEG Rust firmware driven from Python (independently signed messages, real firmware logic).

Adversarial checklist items exercised here:
  #3 missed quorum heartbeats / tamper or battery trips -> keys zeroized, device bricked forever
  #5 firmware rollback, replayed or expired offline licenses -> rejected
  #6 (end-to-end) AWIC runs a batch only with a ticket derived from a valid CPU-TEE classifier signature
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from hwgov.awic.model import AwicGoldenModel
from hwgov.awic.weights import load_reference
from hwgov.eda.manifest import rtl_top
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model
from hwgov.wire import (
    CTX_LOCATION,
    CTX_SNAPSHOT,
    ClassifierAuthorization,
    LocationResponse,
    SnapshotReport,
    awic_batch_tag,
    verify,
)
from tests.m1_awic.awic_driver import WA_READY, AwicDriver
from tests.m2_flexheg.fw_harness import PUF_IDENTITY, Authorities, FirmwareSim

pytestmark = pytest.mark.firmware

T0 = 1_000


@pytest.fixture
def auth() -> Authorities:
    return Authorities()


@pytest.fixture
def fw(auth: Authorities) -> Iterator[FirmwareSim]:
    sim = FirmwareSim(auth)
    assert sim.config_reply == "OK"
    yield sim
    sim.close()


@pytest.fixture
def live(fw: FirmwareSim) -> FirmwareSim:
    fw.bring_up(T0)
    status = fw.status()
    assert status["state"] == "Operational" and status["interlock"] == "1"
    return fw


# --- provisioning & PUF ---------------------------------------------------------------------------


def test_provisioning_derives_stable_identity(fw: FirmwareSim, auth: Authorities) -> None:
    ids = fw.provision()
    assert len(bytes.fromhex(ids["device_id"])) == 32
    assert fw.status()["state"] == "Provisioned"
    again = FirmwareSim(auth)
    try:
        assert again.provision(noise_ppm=5_000)["device_id"] == ids["device_id"]  # same PUF, new noise
    finally:
        again.close()
    assert (
        fw.cmd(f"PROVISION identity={PUF_IDENTITY.hex()} helper=00 noise_ppm=0 noise_seed=1")
        == "ERR Malformed"
    )


def test_cloned_helper_on_another_device_fails_closed(fw: FirmwareSim) -> None:
    helper = fw.fields(fw.cmd(f"ENROLL identity={PUF_IDENTITY.hex()} seed={'ab' * 32}"))["helper"]
    clone = b"\x77" * 32  # a different physical device presenting the original's helper data
    reply = fw.cmd(f"PROVISION identity={clone.hex()} helper={helper} noise_ppm=0 noise_seed=5")
    assert reply == "ERR PufFailure"
    assert fw.status()["state"] == "Uninitialized"


def test_secure_boot_refuses_rolled_back_firmware(auth: Authorities) -> None:
    sim = FirmwareSim(auth, fw=1, burned=3)
    try:
        assert sim.config_reply == "ERR Rollback"
    finally:
        sim.close()


# --- quorum continue-heartbeat ------------------------------------------------------------------------


def test_heartbeat_requires_every_authority(fw: FirmwareSim) -> None:
    fw.provision()
    fw.cmd(f"TIME {T0}")
    assert fw.send_heartbeat(T0, signers=[0, 1]) == "ERR QuorumNotMet(2/3)"
    assert fw.send_heartbeat(T0, signers=[0, 0, 1]) == "ERR QuorumNotMet(2/3)"  # duplicate signer
    assert fw.send_heartbeat(T0, signers=[0, 1, 2]).startswith("OK")


def test_heartbeat_replay_expiry_fleet_and_period_checks(fw: FirmwareSim) -> None:
    fw.provision()
    fw.cmd(f"TIME {T0}")
    assert fw.send_heartbeat(T0).startswith("OK")
    assert fw.send_heartbeat(T0, epoch=fw.hb_epoch) == "ERR Replay"
    assert fw.send_heartbeat(T0 - 700, valid_for=600) == "ERR Expired"
    assert fw.send_heartbeat(T0, fleet_id=b"\x00" * 32) == "ERR WrongFleet"
    assert fw.send_heartbeat(T0, valid_for=10 * 3600) == "ERR Malformed"  # beyond the max period


def test_heartbeat_renewal_keeps_device_operational(live: FirmwareSim) -> None:
    now = T0
    for _ in range(5):
        now += 500
        assert live.cmd(f"TIME {now}") == "OK"
        assert live.send_heartbeat(now).startswith("OK")
        assert live.fields(live.cmd("TICK"))["state"] == "Operational"


def test_missed_heartbeat_quorum_bricks_and_zeroizes(live: FirmwareSim) -> None:
    """Adversarial #3: no quorum 'continue' before the deadline -> irreversible brick."""
    deadline = int(live.status()["deadline"])
    assert live.cmd(f"TIME {deadline}") == "OK"
    status = live.fields(live.cmd("TICK"))
    assert status["state"] == "Bricked" and status["zeroized"] == "1" and status["interlock"] == "0"
    assert int(status["cause"]) & 0x80
    assert live.send_heartbeat(deadline) == "ERR Bricked"
    assert live.cmd("SESSIONKEY") == "ERR Bricked"
    assert live.status()["log_ok"] == "1"


@pytest.mark.parametrize(
    ("sensor_line", "cause_bit"),
    [
        ("mesh=0 lid=1 light=1 temp_mc=35000 volt_mv=850 battery_mv=3600 main=1", 0x01),
        ("mesh=1 lid=0 light=1 temp_mc=35000 volt_mv=850 battery_mv=3600 main=1", 0x02),
        ("mesh=1 lid=1 light=0 temp_mc=35000 volt_mv=850 battery_mv=3600 main=1", 0x04),
        ("mesh=1 lid=1 light=1 temp_mc=-30000 volt_mv=850 battery_mv=3600 main=1", 0x08),
        ("mesh=1 lid=1 light=1 temp_mc=35000 volt_mv=1100 battery_mv=3600 main=1", 0x10),
        ("mesh=1 lid=1 light=1 temp_mc=35000 volt_mv=850 battery_mv=2500 main=0", 0x60),
    ],
)
def test_tamper_and_power_trips_brick(live: FirmwareSim, sensor_line: str, cause_bit: int) -> None:
    assert live.cmd(f"SENSORS {sensor_line}") == "OK"
    status = live.fields(live.cmd("TICK"))
    assert status["state"] == "Bricked" and status["zeroized"] == "1"
    assert int(status["cause"]) & cause_bit == cause_bit


def test_clock_moving_backwards_bricks(live: FirmwareSim) -> None:
    assert live.cmd(f"TIME {T0 - 1}") == "ERR ClockFault"
    status = live.status()
    assert status["state"] == "Bricked" and int(status["cause"]) & 0x100


def test_main_power_loss_on_healthy_battery_is_tolerated(live: FirmwareSim) -> None:
    live.cmd("SENSORS mesh=1 lid=1 light=1 temp_mc=35000 volt_mv=850 battery_mv=3600 main=0")
    assert live.fields(live.cmd("TICK"))["state"] == "Operational"


# --- offline licensing --------------------------------------------------------------------------------


def test_license_rejections(fw: FirmwareSim) -> None:
    """Adversarial #5 (license half): replayed / expired / forged / unbound licenses are rejected."""
    ids = fw.provision()
    device_id = bytes.fromhex(ids["device_id"])
    fw.cmd(f"TIME {T0}")
    nonce, _, _ = fw.snapshot(b"\x22" * 32)
    good = fw.license_message(device_id, T0, nonce, b"\x22" * 32)
    assert fw.send_license(fw.license_message(device_id, T0, nonce, b"\x22" * 32, signers=(0,))) == (
        "ERR QuorumNotMet(1/2)"
    )
    assert fw.send_license(fw.license_message(b"\x00" * 32, T0, nonce, b"\x22" * 32)) == "ERR WrongDevice"
    assert fw.send_license(fw.license_message(device_id, T0, nonce, b"\x33" * 32)) == "ERR SnapshotMismatch"
    assert (
        fw.send_license(fw.license_message(device_id, T0, b"\x00" * 16, b"\x22" * 32))
        == "ERR SnapshotMismatch"
    )
    assert fw.send_license(fw.license_message(device_id, T0, nonce, b"\x22" * 32, min_fw=9)) == "ERR Rollback"
    expired = fw.license_message(device_id, 0, nonce, b"\x22" * 32, lifetime=T0 // 2)  # ended at t=500
    assert fw.send_license(expired) == "ERR Expired"
    assert fw.send_license(good).startswith("OK")
    assert fw.send_license(good) == "ERR Replay"  # identical license replayed
    stale = fw.license_message(device_id, T0, nonce, b"\x22" * 32, seq=1)
    assert fw.send_license(stale) == "ERR Replay"  # older sequence number


def test_budget_exhaustion_suspends_and_renewal_restores(live: FirmwareSim) -> None:
    assert live.cmd("CONSUME 600") == "OK budget=400"
    assert live.cmd("CONSUME 500") == "ERR BudgetExhausted"
    status = live.status()
    assert status["state"] == "Suspended" and status["interlock"] == "0" and status["zeroized"] == "0"
    nonce, body, _ = live.snapshot(b"\x44" * 32)
    report = SnapshotReport.parse(body)
    assert report.flops_used_pflop == 1100
    renewal = live.license_message(report.device_id, T0, nonce, b"\x44" * 32, budget=5000)
    assert live.send_license(renewal).startswith("OK")
    status = live.status()
    assert status["state"] == "Operational" and status["budget"] == "5000"


# --- anti-rollback firmware updates -------------------------------------------------------------------


def test_firmware_rollback_rejected_by_monotonic_counter(live: FirmwareSim) -> None:
    """Adversarial #5: once v4 is committed, v2/v3 can never be installed again."""
    assert live.cmd("FWUPDATE " + live.firmware_message(4).hex()) == "OK fw=4"
    assert live.status()["counter"] == "4"
    for old in (2, 3):
        assert live.cmd("FWUPDATE " + live.firmware_message(old).hex()) == "ERR Rollback"
    assert live.cmd("FWUPDATE " + live.firmware_message(5, signers=(0,)).hex()) == "ERR QuorumNotMet(1/2)"
    assert live.cmd("FWUPDATE " + live.firmware_message(4).hex()) == "OK fw=4"
    assert live.status()["fw"] == "4"


# --- attestation ----------------------------------------------------------------------------------------


def test_snapshot_and_location_responses_parse_in_python(live: FirmwareSim) -> None:
    nonce, body, _ = live.snapshot(b"\x55" * 32)
    report = SnapshotReport.parse(body)
    assert report.report_nonce == nonce and report.shard_digest == b"\x55" * 32
    anchor, challenge = os.urandom(16), os.urandom(32)
    loc = live.fields(live.cmd(f"LOCATE anchor={anchor.hex()} nonce={challenge.hex()}"))
    response = LocationResponse.parse(bytes.fromhex(loc["body"]))
    assert response.anchor_id == anchor and response.nonce == challenge
    assert response.device_id == report.device_id


def test_attestation_signatures_verify_against_published_key(auth: Authorities) -> None:
    sim = FirmwareSim(auth)
    try:
        ids = sim.provision()
        public = bytes.fromhex(ids["attest_pub"])
        sim.cmd(f"TIME {T0}")
        _, body, sig = sim.snapshot(b"\x66" * 32)
        assert verify(public, CTX_SNAPSHOT, body, sig)
        assert not verify(public, CTX_LOCATION, body, sig)  # domain separated
        loc = sim.fields(sim.cmd(f"LOCATE anchor={'aa' * 16} nonce={'bb' * 32}"))
        assert verify(public, CTX_LOCATION, bytes.fromhex(loc["body"]), bytes.fromhex(loc["sig"]))
    finally:
        sim.close()


def test_bandwidth_window_ticket_quorum_and_replay(live: FirmwareSim) -> None:
    assert (
        live.cmd("WINDOW " + live.window_message(1, T0, 172_800).hex())
        == "OK window_seq=1 start=1000 duration=172800"
    )
    assert live.cmd("WINDOW " + live.window_message(1, T0, 172_800).hex()) == "ERR Replay"
    assert live.cmd("WINDOW " + live.window_message(2, T0 + 50, 100).hex()) == "ERR NotYetValid"
    # RT-01: a correctly signed ticket for another pod is refused and does not consume the sequence.
    other_pod = live.window_message(2, T0, 100, pod_id=b"\x02" * 16)
    assert live.cmd("WINDOW " + other_pod.hex()) == "ERR WrongDevice"
    assert live.cmd("WINDOW " + live.window_message(2, T0, 100).hex()).startswith("OK window_seq=2")


# --- batch authorization (firmware side of the classifier gate) ---------------------------------------


def _authorize(fw: FirmwareSim, body: bytes, sig: bytes, tokens: list[int]) -> str:
    return fw.cmd(f"AUTHORIZE body={body.hex()} sig={sig.hex()} tokens={bytes(tokens).hex()}")


def test_batch_ticket_matches_python_hmac(live: FirmwareSim, auth: Authorities) -> None:
    tokens = [1, 2, 3]
    cls, sig = auth.classifier.classify(0, tokens)
    reply = live.fields(_authorize(live, cls.body(), sig, tokens))
    key = bytes.fromhex(live.fields(live.cmd("SESSIONKEY"))["key"])
    assert reply["ctr"] == "0"
    assert bytes.fromhex(reply["tag"]) == awic_batch_tag(key, 0, tokens)


def test_batch_authorization_rejections(live: FirmwareSim, auth: Authorities) -> None:
    denied, sig = auth.classifier.classify(0, [13, 13])
    assert _authorize(live, denied.body(), sig, [13, 13]) == "ERR Denied"
    ok, sig = auth.classifier.classify(0, [4, 5])
    assert _authorize(live, ok.body(), bytes(64), [4, 5]) == "ERR BadSignature"
    assert _authorize(live, ok.body(), sig, [4, 6]) == "ERR PromptMismatch"
    forged = ClassifierAuthorization(ok.model_id, 0, 2, ok.prompt_digest, 1, b"\x00" * 32)
    assert _authorize(live, forged.body(), sig, [4, 5]) == "ERR BadSignature"
    assert _authorize(live, ok.body(), sig, [4, 5]).startswith("OK ctr=0")
    assert _authorize(live, ok.body(), sig, [4, 5]) == "ERR Replay"
    live.cmd("CONSUME 1000")
    nxt, sig = auth.classifier.classify(1, [4, 5])
    assert _authorize(live, nxt.body(), sig, [4, 5]) == "ERR InterlockClosed"


@pytest.fixture(scope="module")
def awic_library() -> Path:
    return build_cxxrtl_model("awic_top", rtl_top("awic_top").paths())


@pytest.mark.rtl
def test_end_to_end_classifier_firmware_awic(
    live: FirmwareSim, auth: Authorities, awic_library: Path
) -> None:
    """Adversarial #6 end-to-end: Python classifier -> Rust firmware ticket -> AWIC RTL inference."""
    session_key = bytes.fromhex(live.fields(live.cmd("SESSIONKEY"))["key"])
    reference = load_reference()
    golden = AwicGoldenModel(reference)
    with CxxrtlSimulator(awic_library) as sim:
        chip = AwicDriver(sim, session_key)
        chip.reset()
        assert chip.load_weights(reference.to_bytes()) == WA_READY
        for ctr, prompt in enumerate(([3, 1, 4], [2, 7], [9])):
            cls, sig = auth.classifier.classify(ctr, prompt)
            ticket = live.fields(_authorize(live, cls.body(), sig, prompt))
            result = chip.run_batch(prompt, ctr=int(ticket["ctr"]), tag=bytes.fromhex(ticket["tag"]))
            assert result.granted and result.tokens == golden.run(prompt)
        # A prompt the classifier denies never yields a ticket, so the chip stays stalled.
        cls, sig = auth.classifier.classify(3, [13, 13])
        assert _authorize(live, cls.body(), sig, [13, 13]) == "ERR Denied"
        stalled = chip.run_batch([13, 13], ctr=3, tag=bytes(32))
        assert stalled.auth_fail and stalled.tokens == []
        # Re-using a genuine earlier ticket on the chip is rejected (anti-replay in silicon).
        cls0, sig0 = auth.classifier.classify(0, [3, 1, 4])
        assert _authorize(live, cls0.body(), sig0, [3, 1, 4]) == "ERR Replay"
        replay = chip.run_batch([3, 1, 4], ctr=0, tag=awic_batch_tag(session_key, 0, [3, 1, 4]))
        assert replay.auth_fail and replay.tokens == []
