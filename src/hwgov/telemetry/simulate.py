"""Synthetic chip telemetry for workload-signature experiments.

NOT measured data. A parametric model of per-chip power (W), hardware FLOP utilization (HFU), memory-
bandwidth utilization and NIC bytes, sampled at ``hz`` for a pod of ``groups`` tensor-parallel groups.
It encodes the qualitative distinctions MIRI describes so the detection *pipeline* can be exercised:

* inference (MIRI p. 91): groups serve requests independently — compute-bound prefill bursts (high HFU)
  then memory-bound decode (low HFU, high memory bandwidth), irregular timing, no pod-wide synchrony;
* data-parallel training (MIRI pp. 91-92): every chip steps together — compute phase, then a gradient
  all-reduce phase (power dip, network burst) at a fixed period;
* throttled training (MIRI p. 27 / p. 36: "making training 20% slower in order to look like inference"):
  duty factor ``duty`` in (0, 1] via idle insertion or clock capping, optional step-timing jitter;
* start-up (MIRI p. 91): idle chips beginning work simultaneously, or staggered to evade detection.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Literal

import numpy as np
import numpy.typing as npt

Array = npt.NDArray[np.float64]


@dataclass(frozen=True)
class PodShape:
    groups: int = 8
    chips_per_group: int = 8
    hz: int = 20
    seconds: int = 60

    @property
    def chips(self) -> int:
        return self.groups * self.chips_per_group

    @property
    def samples(self) -> int:
        return self.hz * self.seconds


@dataclass(frozen=True)
class ChipModel:
    """Linear power model (H100-SXM-like envelope); per-chip static variation and sample noise."""

    idle_w: float = 90.0
    tdp_w: float = 700.0
    mem_w: float = 150.0
    noise_w: float = 8.0
    variation: float = 0.03

    def power(self, hfu: Array, mem: Array, rng: np.random.Generator) -> Array:
        compute_w = self.tdp_w - self.idle_w - self.mem_w
        scale = 1.0 + rng.normal(0.0, self.variation, size=(hfu.shape[0], 1))
        noise = rng.normal(0.0, self.noise_w, size=hfu.shape)
        return np.clip((self.idle_w + compute_w * hfu + self.mem_w * mem) * scale + noise, 0.0, None)


@dataclass(frozen=True)
class Telemetry:
    shape: PodShape
    power: Array  # (chips, samples) W
    hfu: Array
    mem: Array
    net: Array  # NIC bytes per second per chip


@dataclass(frozen=True)
class InferenceProfile:
    name: str
    prefill_hfu: float
    prefill_mem: float
    decode_hfu: float
    decode_mem: float
    prefill_s: tuple[float, float]
    decode_s: tuple[float, float]
    net_bytes_per_s: float


APPROVED_MODEL = InferenceProfile("approved-70b", 0.55, 0.35, 0.12, 0.75, (0.3, 1.2), (2.0, 6.0), 2_000.0)
OTHER_MODEL = InferenceProfile("unapproved-400b", 0.62, 0.42, 0.07, 0.90, (0.8, 2.5), (3.0, 9.0), 1_500.0)


@dataclass(frozen=True)
class TrainingProfile:
    step_s: float = 4.0
    comm_frac: float = 0.15
    compute_hfu: float = 0.50
    compute_mem: float = 0.45
    comm_hfu: float = 0.05
    comm_mem: float = 0.20
    net_bytes_per_s: float = 4e8
    duty: float = 1.0
    throttle: Literal["idle", "clock"] = "idle"
    jitter: float = 0.0


IDLE_HFU, IDLE_MEM = 0.02, 0.03
DEFAULT_CHIP = ChipModel()


def _assemble(shape: PodShape, hfu_g: Array, mem_g: Array, net_g: Array, rng: np.random.Generator,
              *, chip: ChipModel) -> Telemetry:  # fmt: skip
    """Broadcast group timelines to chips (+ per-chip deviation) and derive power."""
    rep = shape.chips_per_group
    hfu = np.clip(np.repeat(hfu_g, rep, axis=0) + rng.normal(0.0, 0.015, (shape.chips, shape.samples)), 0, 1)
    mem = np.clip(np.repeat(mem_g, rep, axis=0) + rng.normal(0.0, 0.015, (shape.chips, shape.samples)), 0, 1)
    net = np.repeat(net_g, rep, axis=0)
    return Telemetry(shape, chip.power(hfu, mem, rng), hfu, mem, net)


def inference(shape: PodShape, profile: InferenceProfile, load: float, rng: np.random.Generator,
              *, chip: ChipModel = DEFAULT_CHIP) -> Telemetry:  # fmt: skip
    """Each TP group independently alternates request service (prefill then decode) and idle gaps;
    ``load`` in (0, 1] is the fraction of time groups are busy."""
    n = shape.samples
    hfu_g = np.full((shape.groups, n), IDLE_HFU)
    mem_g = np.full((shape.groups, n), IDLE_MEM)
    net_g = np.zeros((shape.groups, n))
    for g in range(shape.groups):
        t = int(rng.integers(0, 2 * shape.hz))
        while t < n:
            p = int(rng.uniform(*profile.prefill_s) * shape.hz)
            d = int(rng.uniform(*profile.decode_s) * shape.hz)
            hfu_g[g, t : t + p] = profile.prefill_hfu + rng.normal(0, 0.03)
            mem_g[g, t : t + p] = profile.prefill_mem
            hfu_g[g, t + p : t + p + d] = profile.decode_hfu + rng.normal(0, 0.01)
            mem_g[g, t + p : t + p + d] = profile.decode_mem + rng.normal(0, 0.02)
            net_g[g, t : t + p + d] = profile.net_bytes_per_s
            busy = p + d
            gap = rng.exponential(busy * (1.0 - load) / max(load, 1e-3))
            t += busy + int(gap)
    return _assemble(shape, hfu_g, mem_g, net_g, rng, chip=chip)


def training(shape: PodShape, profile: TrainingProfile, rng: np.random.Generator,
             *, chip: ChipModel = DEFAULT_CHIP) -> Telemetry:  # fmt: skip
    """Data-parallel steps shared by every group (all-reduce forces pod-wide alignment)."""
    n = shape.samples
    hfu = np.full(n, IDLE_HFU)
    mem = np.full(n, IDLE_MEM)
    net = np.zeros(n)
    compute_s = profile.step_s * (1.0 - profile.comm_frac)
    comm_s = profile.step_s * profile.comm_frac
    level = profile.compute_hfu
    idle_s = 0.0
    if profile.throttle == "clock":
        level *= profile.duty
        compute_s /= profile.duty
    else:
        idle_s = profile.step_s * (1.0 / profile.duty - 1.0)
    t = -int(rng.uniform(0, profile.step_s * shape.hz))  # random phase at window start
    while t < n:
        k = 1.0 + rng.uniform(-profile.jitter, profile.jitter)
        c, m, i = (int(x * k * shape.hz) for x in (compute_s, comm_s, idle_s))
        lo = max(t, 0)
        hfu[lo : max(t + c, 0)] = level
        mem[lo : max(t + c, 0)] = profile.compute_mem
        a, b = max(t + c, 0), max(t + c + m, 0)
        hfu[a:b], mem[a:b], net[a:b] = profile.comm_hfu, profile.comm_mem, profile.net_bytes_per_s
        t += c + m + i
    tile = np.tile
    jitter = rng.normal(0.0, 0.005, (shape.groups, 1))
    return _assemble(shape, tile(hfu, (shape.groups, 1)) + jitter, tile(mem, (shape.groups, 1)),
                     tile(net, (shape.groups, 1)), rng, chip=chip)  # fmt: skip


def desynchronized_training(shape: PodShape, profile: TrainingProfile, rng: np.random.Generator,
                            *, chip: ChipModel = DEFAULT_CHIP) -> Telemetry:  # fmt: skip
    """Evasive local-SGD variant: every TP group trains its own replica with an independent phase and a
    +-10 % different step time (syncing only rarely), to suppress pod-wide synchrony."""
    one = PodShape(1, shape.chips_per_group, shape.hz, shape.seconds)
    parts = [
        training(one, replace(profile, step_s=profile.step_s * float(rng.uniform(0.9, 1.1))), rng, chip=chip)
        for _ in range(shape.groups)
    ]
    return Telemetry(
        shape,
        np.vstack([p.power for p in parts]),
        np.vstack([p.hfu for p in parts]),
        np.vstack([p.mem for p in parts]),
        np.vstack([p.net for p in parts]),
    )


def with_startup(
    tel: Telemetry, onsets_s: Array, rng: np.random.Generator, *, chip: ChipModel = DEFAULT_CHIP
) -> Telemetry:
    """Hold each chip idle until its onset time (seconds), then show the workload."""
    shape = tel.shape
    t = np.arange(shape.samples)[None, :] / shape.hz
    active = t >= onsets_s[:, None]
    hfu = np.where(active, tel.hfu, IDLE_HFU)
    mem = np.where(active, tel.mem, IDLE_MEM)
    net = np.where(active, tel.net, 0.0)
    return Telemetry(shape, chip.power(hfu, mem, rng), hfu, mem, net)


def onsets(shape: PodShape, kind: Literal["synchronous", "staggered", "per_group"], start_s: float,
           spread_s: float, rng: np.random.Generator) -> Array:  # fmt: skip
    """Start times: all chips together (training), spread uniformly (evasion), or per TP group (inference)."""
    if kind == "synchronous":
        return start_s + np.abs(rng.normal(0.0, spread_s, shape.chips))
    if kind == "staggered":
        return start_s + rng.uniform(0.0, spread_s, shape.chips)
    per_group = start_s + rng.uniform(0.0, spread_s, shape.groups)
    return np.repeat(per_group, shape.chips_per_group)


def throttled(profile: TrainingProfile, slowdown_pct: int, mode: Literal["idle", "clock"] = "idle",
              jitter: float = 0.0) -> TrainingProfile:  # fmt: skip
    """Training deliberately slowed by ``slowdown_pct`` % (20-50 % per MIRI) to resemble inference."""
    return replace(profile, duty=1.0 / (1.0 + slowdown_pct / 100.0), throttle=mode, jitter=jitter)
