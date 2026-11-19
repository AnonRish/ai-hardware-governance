"""Latency-based location attestation (MIRI p. 16: "chips using a time-based ping to servers throughout the
world in order to locate themselves (Brass & Aarne, 2024)"; pp. 74-75 "Ping-based location tracking").

Physics gives a *one-sided* guarantee: a responder can always add delay but cannot answer faster than a
signal can travel, so each anchor's round-trip time bounds the device's distance from that anchor from
above::

    d(anchor, device) <= v_max * max(0, RTT - t_proc_min) / 2

``v_max`` defaults to the vacuum speed of light (sound even against microwave / free-space links); the
fibre speed may only be used where a deployment can rule faster links out. A claim "device within R km of
site S" is accepted iff some anchor gives ``d(anchor, S) + bound <= R`` (triangle inequality — sound for
every point of the feasible region, no grid approximation). Responses are LOC1 bodies signed inside the
FlexHEG enclosure (``FLEXHEG-LOCATION-v1``), bound to a fresh anchor nonce, the anchor id and a strictly
increasing response counter. Soundness assumes the device key cannot be extracted (FlexHEG anti-tamper)
and that anchors are honest with trustworthy clocks; a relay at the declared site cannot help a remote
device because the relay's forwarding delay only loosens every bound.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass, field

from hwgov.wire import CTX_LOCATION, LocationResponse, WireError, verify

C_KM_PER_MS = 299.792458  # vacuum
FIBRE_KM_PER_MS = 0.68 * C_KM_PER_MS
EARTH_RADIUS_KM = 6371.0088


@dataclass(frozen=True)
class GeoPoint:
    lat: float
    lon: float


def haversine_km(a: GeoPoint, b: GeoPoint) -> float:
    p1, p2 = math.radians(a.lat), math.radians(b.lat)
    dphi, dlmb = p2 - p1, math.radians(b.lon - a.lon)
    h = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dlmb / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(h)))


@dataclass(frozen=True)
class Anchor:
    anchor_id: bytes  # 16 bytes, as in LOC1
    name: str
    point: GeoPoint


@dataclass(frozen=True)
class Challenge:
    anchor_id: bytes
    nonce: bytes

    @staticmethod
    def fresh(anchor: Anchor) -> Challenge:
        return Challenge(anchor.anchor_id, os.urandom(32))


@dataclass(frozen=True)
class Measurement:
    """What an anchor records: its challenge, the signed response and the measured round-trip time."""

    challenge: Challenge
    response_body: bytes
    signature: bytes
    rtt_ms: float


@dataclass
class Attestation:
    accepted: bool
    bound_km: float  # sound upper bound on d(device, site)
    problems: list[str] = field(default_factory=list)
    distance_bounds_km: dict[str, float] = field(default_factory=dict)
    excess_delay_ms: float = 0.0  # vs the calibrated expectation for the declared site (relay indicator)

    @property
    def relay_suspected(self) -> bool:
        return self.excess_delay_ms > 5.0


class LocationVerifier:
    """Treaty-side verifier holding the anchor directory and the registered device attestation keys."""

    def __init__(
        self,
        anchors: list[Anchor],
        *,
        v_max_km_per_ms: float = C_KM_PER_MS,
        proc_min_ms: float = 0.02,
        path_inflation: float = 1.5,
    ) -> None:
        self.anchors = {a.anchor_id: a for a in anchors}
        self.v_max = v_max_km_per_ms
        self.proc_min_ms = proc_min_ms
        self.path_inflation = path_inflation  # calibration for the excess-delay (relay) indicator only
        self.devices: dict[bytes, bytes] = {}
        self._last_seq: dict[bytes, int] = {}

    def register(self, device_id: bytes, attest_public_key: bytes) -> None:
        self.devices[device_id] = attest_public_key

    def bound_km(self, rtt_ms: float) -> float:
        return self.v_max * max(0.0, rtt_ms - self.proc_min_ms) / 2.0

    def _check_response(self, device_id: bytes, m: Measurement) -> tuple[str | None, int]:
        key = self.devices.get(device_id)
        if key is None:
            return "unregistered device", -1
        if not verify(key, CTX_LOCATION, m.response_body, m.signature):
            return "bad signature", -1
        try:
            resp = LocationResponse.parse(m.response_body)
        except WireError:
            return "malformed LOC1 body", -1
        problem = None
        if resp.device_id != device_id:
            problem = "response from a different device"
        elif resp.anchor_id != m.challenge.anchor_id or resp.anchor_id not in self.anchors:
            problem = "response bound to the wrong anchor"
        elif resp.nonce != m.challenge.nonce:
            problem = "stale or replayed nonce"
        return problem, (-1 if problem else resp.response_seq)

    def attest(
        self, device_id: bytes, site: GeoPoint, radius_km: float, measurements: list[Measurement]
    ) -> Attestation:
        """Accept iff every response is authentic and fresh and some anchor proves proximity to ``site``."""
        problems: list[str] = []
        bounds: dict[bytes, float] = {}
        last = self._last_seq.get(device_id, -1)
        for m in measurements:
            problem, seq = self._check_response(device_id, m)
            if problem is None and seq <= last:
                problem = "response counter did not increase (replay)"
            if problem is not None:
                problems.append(
                    f"{self.anchors.get(m.challenge.anchor_id, Anchor(b'', '?', site)).name}: {problem}"
                )
                continue
            last = seq
            bounds[m.challenge.anchor_id] = min(
                bounds.get(m.challenge.anchor_id, math.inf), self.bound_km(m.rtt_ms)
            )
        self._last_seq[device_id] = last
        ids = list(bounds)
        for i, a in enumerate(ids):  # disks must intersect, else the measurements are inconsistent
            for b in ids[i + 1 :]:
                if haversine_km(self.anchors[a].point, self.anchors[b].point) > bounds[a] + bounds[b]:
                    problems.append(f"inconsistent bounds: {self.anchors[a].name} / {self.anchors[b].name}")
        bound = min(
            (haversine_km(self.anchors[a].point, site) + r for a, r in bounds.items()), default=math.inf
        )
        excess = [
            m.rtt_ms - self.expected_rtt_ms(self.anchors[m.challenge.anchor_id].point, site)
            for m in measurements
            if m.challenge.anchor_id in bounds
        ]
        return Attestation(
            accepted=not problems and bound <= radius_km,
            bound_km=bound,
            problems=problems,
            distance_bounds_km={self.anchors[a].name: r for a, r in bounds.items()},
            excess_delay_ms=min(excess, default=0.0),
        )

    def expected_rtt_ms(self, anchor: GeoPoint, site: GeoPoint) -> float:
        """Calibrated honest RTT (fibre, path inflation) — used only for the relay indicator."""
        return 2.0 * self.path_inflation * haversine_km(anchor, site) / FIBRE_KM_PER_MS + 2 * self.proc_min_ms


def simulated_rtt_ms(
    anchor: GeoPoint,
    device: GeoPoint,
    *,
    inflation: float,
    proc_ms: float,
    added_delay_ms: float = 0.0,
    relay: GeoPoint | None = None,
) -> float:
    """Network model for tests: fibre propagation x path inflation + processing (+ adversarial delay /
    relay hop). Never faster than light, by construction."""
    if relay is None:
        path = haversine_km(anchor, device)
        return 2.0 * inflation * path / FIBRE_KM_PER_MS + proc_ms + added_delay_ms
    hop1, hop2 = haversine_km(anchor, relay), haversine_km(relay, device)
    return 2.0 * inflation * (hop1 + hop2) / FIBRE_KM_PER_MS + 2 * proc_ms + added_delay_ms
