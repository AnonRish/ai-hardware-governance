"""Seeded instruction streams for ``act_tile`` under the calibration profiles (ARCHITECTURE.md §18).

A stream is one ``TileInputs`` per cycle. The scheduler holds an operation until the tile takes it
(``op_ready = op_valid & exec_en & can``, with ``exec_en`` = 1 throughout an authorised window), so
interconnect back-pressure (``fo_ready`` / ``fi_valid``, drawn per cycle) turns into stall cycles. Every
stream starts with a warm-up that fills the SRAM with random words over the interconnect and loads weights;
the window proper follows. Operand data are uniform random bytes.

* ``EXTERNAL_INFERENCE`` - requests (load weights, 4-12 MACs over stored activations, store the result, 30 %
  of them sent out) arriving at a seed-dependent load of 30-95 %, idle between requests;
* ``CAPABILITIES_RND`` - training steps: forward and backward passes (MAC runs, stores), weight updates (UPD)
  and a gradient all-reduce (SEND / RECV bursts under 50-90 % link readiness), almost no idle time;
* ``NON_CAP_SAFETY_RND`` - probing / evaluation: streamed-operand MAC runs (MACI), probe stores, occasional
  weight loads, moderate idle time;
* ``WHOLE_CHIP_IDLE`` - long idle stretches (the clock gate closes after the idle window) with rare
  housekeeping bursts;
* ``MIXED`` - 64-256-cycle segments drawn from the four above.

The profile name is the auditor's label of a reference run. It selects the generator here and is reported
next to calibration errors; it is never an input of the power model.
"""

from __future__ import annotations

import hashlib
import random
from collections.abc import Iterator
from dataclasses import dataclass
from enum import Enum

from hwgov.power.tile_model import Op, TileInputs

WORDS = 32
WEIGHTS = range(8)
ACTIVATIONS = range(8, 24)
OUTPUTS = range(24, 32)


class Profile(Enum):
    EXTERNAL_INFERENCE = "EXTERNAL_INFERENCE"
    CAPABILITIES_RND = "CAPABILITIES_RND"
    NON_CAP_SAFETY_RND = "NON_CAP_SAFETY_RND"
    WHOLE_CHIP_IDLE = "WHOLE_CHIP_IDLE"
    MIXED = "MIXED"


@dataclass(frozen=True)
class Idle:
    cycles: int


@dataclass(frozen=True)
class Instr:
    op: Op
    addr: int = 0
    data: int = 0


Item = Idle | Instr


def rng_for(profile: Profile, seed: int, purpose: str) -> random.Random:
    """An independent stream per (profile, seed, purpose): seeds never share random numbers."""
    digest = hashlib.sha256(f"hwgov-power|{profile.value}|{seed}|{purpose}".encode()).digest()
    return random.Random(int.from_bytes(digest[:16], "big"))  # noqa: S311 - reproducible workloads, not crypto


def _inference(rng: random.Random) -> Iterator[Item]:
    load = rng.uniform(0.3, 0.95)
    while True:
        k = rng.randint(4, 12)
        yield Instr(Op.LDW, rng.choice(WEIGHTS))
        for _ in range(k):
            yield Instr(Op.MAC, rng.choice(ACTIVATIONS))
        yield Instr(Op.ST, rng.choice(OUTPUTS))
        busy = k + 2
        if rng.random() < 0.3:
            yield Instr(Op.SEND)
            busy += 1
        gap = round(rng.expovariate(load / ((1 - load) * busy))) if load < 1 else 0
        if gap:
            yield Idle(gap)


def _training(rng: random.Random) -> Iterator[Item]:
    while True:
        k = rng.randint(4, 10)
        for _pass in ("forward", "backward"):
            yield Instr(Op.LDW, rng.choice(WEIGHTS))
            for _ in range(k):
                yield Instr(Op.MAC, rng.choice(ACTIVATIONS))
            yield Instr(Op.ST, rng.choice(OUTPUTS))
        for _ in range(rng.randint(2, 6)):
            for _ in range(rng.randint(1, 3)):
                yield Instr(Op.MAC, rng.choice(OUTPUTS))
            yield Instr(Op.UPD, rng.choice(WEIGHTS))
        for _ in range(rng.randint(2, 8)):
            yield Instr(Op.SEND)
            yield Instr(Op.RECV, rng.choice(ACTIVATIONS))
        if rng.random() < 0.1:
            yield Idle(rng.randint(1, 6))


def _safety(rng: random.Random) -> Iterator[Item]:
    while True:
        if rng.random() < 0.4:
            yield Instr(Op.LDW, rng.choice(WEIGHTS))
        for _ in range(rng.randint(4, 16)):
            yield Instr(Op.MACI, data=rng.getrandbits(32))
        yield Instr(Op.ST, rng.choice(OUTPUTS))
        if rng.random() < 0.1:
            yield Instr(Op.SEND)
        if rng.random() < 0.5:
            yield Idle(rng.randint(2, 40))


def _idle(rng: random.Random) -> Iterator[Item]:
    housekeeping = rng.random() < 0.7
    while True:
        yield Idle(rng.randint(150, 450))
        if housekeeping:
            yield Instr(Op.LDW, rng.choice(WEIGHTS))
            yield Instr(Op.MAC, rng.choice(ACTIVATIONS))
            yield Instr(Op.MAC, rng.choice(ACTIVATIONS))
            yield Instr(Op.ST, rng.choice(OUTPUTS))


_GENERATORS = {
    Profile.EXTERNAL_INFERENCE: _inference,
    Profile.CAPABILITIES_RND: _training,
    Profile.NON_CAP_SAFETY_RND: _safety,
    Profile.WHOLE_CHIP_IDLE: _idle,
}

_LINK = {  # (fo_ready probability range, fi_valid probability range)
    Profile.EXTERNAL_INFERENCE: ((0.85, 1.0), (0.85, 1.0)),
    Profile.CAPABILITIES_RND: ((0.5, 0.9), (0.5, 0.9)),
    Profile.NON_CAP_SAFETY_RND: ((0.85, 1.0), (0.85, 1.0)),
    Profile.WHOLE_CHIP_IDLE: ((0.9, 1.0), (0.9, 1.0)),
}


def _mixed(rng: random.Random) -> Iterator[tuple[Profile, Iterator[Item], int]]:
    generators = {
        p: g(random.Random(rng.getrandbits(64)))  # noqa: S311 - reproducible workloads, not crypto
        for p, g in _GENERATORS.items()
    }
    while True:
        p = rng.choice(list(_GENERATORS))
        yield p, generators[p], rng.randint(64, 256)


def _cycles(
    items: Iterator[Item],
    cycles: int,
    rng: random.Random,
    *,
    fo_p: float,
    fi_p: float,
    rows: list[TileInputs],
) -> None:
    """Append ``cycles`` rows: the scheduler holds each instruction until the tile takes it."""
    end = len(rows) + cycles
    while len(rows) < end:
        item = next(items)
        if isinstance(item, Idle):
            for _ in range(min(item.cycles, end - len(rows))):
                rows.append(
                    TileInputs(
                        fo_ready=rng.random() < fo_p,
                        fi_valid=rng.random() < fi_p,
                        fi_data=rng.getrandbits(32),
                    )
                )
            continue
        while len(rows) < end:
            fo, fi = rng.random() < fo_p, rng.random() < fi_p
            rows.append(
                TileInputs(
                    op_valid=True,
                    op_code=int(item.op),
                    op_addr=item.addr,
                    op_data=item.data,
                    fo_ready=fo,
                    fi_valid=fi,
                    fi_data=rng.getrandbits(32),
                )
            )
            if (item.op != Op.SEND or fo) and (item.op != Op.RECV or fi):
                break


def warmup(profile: Profile, seed: int) -> list[TileInputs]:
    """Fill every SRAM word with random data over the interconnect, then load a weight word."""
    rng = rng_for(profile, seed, "warmup")
    rows = [
        TileInputs(op_valid=True, op_code=int(Op.RECV), op_addr=a, fi_valid=True, fi_data=rng.getrandbits(32))
        for a in range(WORDS)
    ]
    rows.append(TileInputs(op_valid=True, op_code=int(Op.LDW), op_addr=rng.choice(WEIGHTS)))
    return rows


def window(profile: Profile, seed: int, cycles: int) -> list[TileInputs]:
    """``cycles`` rows of the profile (the stream after the warm-up)."""
    rng = rng_for(profile, seed, "window")
    link = rng_for(profile, seed, "link")
    rows: list[TileInputs] = []
    if profile is Profile.MIXED:
        for p, items, length in _mixed(rng):
            (fo_lo, fo_hi), (fi_lo, fi_hi) = _LINK[p]
            fo_p = link.uniform(fo_lo, fo_hi)
            fi_p = link.uniform(fi_lo, fi_hi)
            _cycles(items, min(length, cycles - len(rows)), link, fo_p=fo_p, fi_p=fi_p, rows=rows)
            if len(rows) >= cycles:
                return rows
    (fo_lo, fo_hi), (fi_lo, fi_hi) = _LINK[profile]
    items = _GENERATORS[profile](rng)
    fo_p = rng.uniform(fo_lo, fo_hi)
    fi_p = rng.uniform(fi_lo, fi_hi)
    _cycles(items, cycles, link, fo_p=fo_p, fi_p=fi_p, rows=rows)
    return rows
