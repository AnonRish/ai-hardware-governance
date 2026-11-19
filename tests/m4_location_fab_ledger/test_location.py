"""Latency-based location attestation: completeness at the declared site, rejection of moved devices and
relays, randomized soundness (never accepts a device farther than R), replay/forgery rejection, and an
end-to-end run against the Rust FlexHEG firmware's LOC1 responder."""

from __future__ import annotations

import hashlib
import random

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.location import (
    C_KM_PER_MS,
    Anchor,
    Challenge,
    GeoPoint,
    LocationVerifier,
    Measurement,
    haversine_km,
    simulated_rtt_ms,
)
from hwgov.wire import CTX_LOCATION, LocationResponse, public_bytes, sign
from tests.m2_flexheg.fw_harness import Authorities, FirmwareSim

CITIES = {
    "frankfurt": (50.11, 8.68),
    "paris": (48.86, 2.35),
    "warsaw": (52.23, 21.01),
    "milan": (45.46, 9.19),
    "stockholm": (59.33, 18.07),
    "madrid": (40.42, -3.70),
    "ashburn": (39.04, -77.49),
    "singapore": (1.35, 103.82),
    "tokyo": (35.68, 139.69),
}
ANCHORS = [Anchor(hashlib.sha256(n.encode()).digest()[:16], n, GeoPoint(*ll)) for n, ll in CITIES.items()]
SITE = GeoPoint(50.05, 8.57)  # licensed data centre near Frankfurt
SINGAPORE = GeoPoint(1.30, 103.85)
RADIUS_KM = 300.0


class Responder:
    """Python stand-in for the FlexHEG LOC1 responder (same wire format and signing context)."""

    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.generate()
        self.public = public_bytes(self._key)
        self.device_id = hashlib.sha256(self.public).digest()
        self.seq = 0

    def respond(self, ch: Challenge) -> tuple[bytes, bytes]:
        self.seq += 1
        body = LocationResponse(ch.anchor_id, ch.nonce, self.device_id, self.seq).body()
        return body, sign(self._key, CTX_LOCATION, body)


def _measure(
    dev: Responder, where: GeoPoint, rng: random.Random, relay: GeoPoint | None = None
) -> list[Measurement]:
    out = []
    for a in ANCHORS:
        ch = Challenge.fresh(a)
        body, sig = dev.respond(ch)
        rtt = simulated_rtt_ms(
            a.point, where, inflation=rng.uniform(1.2, 2.0), proc_ms=0.05 + rng.random() * 0.2, relay=relay
        )
        out.append(Measurement(ch, body, sig, rtt))
    return out


def _verifier(dev: Responder) -> LocationVerifier:
    v = LocationVerifier(ANCHORS)
    v.register(dev.device_id, dev.public)
    return v


def test_honest_device_at_declared_site_is_accepted() -> None:
    rng = random.Random(1)
    dev = Responder()
    v = _verifier(dev)
    for _ in range(20):
        att = v.attest(dev.device_id, SITE, RADIUS_KM, _measure(dev, SITE, rng))
        assert att.accepted and att.bound_km < 120 and not att.relay_suspected, att


def test_moved_device_and_relay_are_rejected() -> None:
    rng = random.Random(2)
    dev = Responder()
    v = _verifier(dev)
    moved = v.attest(dev.device_id, SITE, RADIUS_KM, _measure(dev, SINGAPORE, rng))
    assert not moved.accepted and moved.bound_km > 9_000
    relayed = v.attest(dev.device_id, SITE, RADIUS_KM, _measure(dev, SINGAPORE, rng, relay=SITE))
    assert not relayed.accepted and relayed.relay_suspected and relayed.excess_delay_ms > 100


def test_randomized_soundness_never_accepts_a_distant_device() -> None:
    rng = random.Random(3)
    dev = Responder()
    v = _verifier(dev)
    accepted_far = 0
    for trial in range(300):
        true = GeoPoint(rng.uniform(-10, 70), rng.uniform(-80, 140))
        measurements = []
        for a in ANCHORS:
            ch = Challenge.fresh(a)
            body, sig = dev.respond(ch)
            d = haversine_km(a.point, true)
            if trial % 3 == 0:  # attacker with a straight vacuum-speed link (fastest physically possible)
                rtt = 2 * d / C_KM_PER_MS + 0.02 + rng.random() * 0.05
            else:
                relay = SITE if trial % 3 == 1 else None
                rtt = simulated_rtt_ms(a.point, true, inflation=rng.uniform(1.0, 2.0), proc_ms=0.02,
                                       added_delay_ms=rng.uniform(0, 3), relay=relay)  # fmt: skip
            assert v.bound_km(rtt) >= d - 1e-6  # every per-anchor bound is sound
            measurements.append(Measurement(ch, body, sig, rtt))
        att = v.attest(dev.device_id, SITE, RADIUS_KM, measurements)
        if att.accepted:
            assert haversine_km(true, SITE) <= RADIUS_KM
        accepted_far += att.accepted and haversine_km(true, SITE) > RADIUS_KM
    assert accepted_far == 0


def test_forgery_replay_and_wrong_anchor_are_rejected() -> None:
    rng = random.Random(4)
    dev, impostor = Responder(), Responder()
    v = _verifier(dev)
    good = _measure(dev, SITE, rng)
    assert v.attest(dev.device_id, SITE, RADIUS_KM, good).accepted
    replay = v.attest(dev.device_id, SITE, RADIUS_KM, good)  # same responses again
    assert not replay.accepted and any("replay" in p for p in replay.problems)
    ch = Challenge.fresh(ANCHORS[0])
    forged_body = LocationResponse(ch.anchor_id, ch.nonce, dev.device_id, 10_000).body()
    forged = Measurement(ch, forged_body, sign(Ed25519PrivateKey.generate(), CTX_LOCATION, forged_body), 0.3)
    assert any("bad signature" in p for p in v.attest(dev.device_id, SITE, RADIUS_KM, [forged]).problems)
    body, sig = dev.respond(ch)
    stale = Measurement(Challenge(ch.anchor_id, b"\x00" * 32), body, sig, 0.3)
    assert any("nonce" in p for p in v.attest(dev.device_id, SITE, RADIUS_KM, [stale]).problems)
    body, sig = dev.respond(ch)
    moved_anchor = Measurement(Challenge(ANCHORS[1].anchor_id, ch.nonce), body, sig, 0.3)
    assert any("wrong anchor" in p for p in v.attest(dev.device_id, SITE, RADIUS_KM, [moved_anchor]).problems)
    body, sig = impostor.respond(Challenge.fresh(ANCHORS[0]))
    assert (
        "unregistered"
        in v.attest(impostor.device_id, SITE, RADIUS_KM, [Measurement(ch, body, sig, 0.3)]).problems[0]
    )


@pytest.mark.firmware
def test_rust_firmware_loc1_responses_attest_end_to_end() -> None:
    sim = FirmwareSim(Authorities())
    try:
        ids = sim.provision()
        device_id, public = bytes.fromhex(ids["device_id"]), bytes.fromhex(ids["attest_pub"])
        v = LocationVerifier(ANCHORS)
        v.register(device_id, public)
        rng = random.Random(5)
        measurements = []
        for a in ANCHORS:
            ch = Challenge.fresh(a)
            reply = sim.fields(sim.cmd(f"LOCATE anchor={ch.anchor_id.hex()} nonce={ch.nonce.hex()}"))
            rtt = simulated_rtt_ms(a.point, SITE, inflation=1.5, proc_ms=0.05 + rng.random() * 0.1)
            measurements.append(
                Measurement(ch, bytes.fromhex(reply["body"]), bytes.fromhex(reply["sig"]), rtt)
            )
        att = v.attest(device_id, SITE, RADIUS_KM, measurements)
        assert att.accepted, att
        assert not v.attest(device_id, SINGAPORE, RADIUS_KM, measurements).accepted  # replayed / wrong site
    finally:
        sim.close()
