"""The binary32 units of the verification-native tile (ARCHITECTURE.md §19).

* the Python model's addition equals IEEE 754 round-to-nearest-even on every normal result - against exact
  rational rounding and against numpy's float32 - on random operands, near-exponent pairs and cancellations;
* integer-to-binary32 conversion is exact;
* the RTL (``fp32_add``, ``fp32_from_int``, CXXRTL) equals the model bit for bit.
"""

from __future__ import annotations

import random
from fractions import Fraction

import numpy as np
import pytest

from hwgov.eda.manifest import rtl_top
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model
from hwgov.verif import fp32


def _rand(rng: random.Random, lo: int = 20, hi: int = 230) -> int:
    return fp32.pack(rng.getrandbits(1), rng.randint(lo, hi), rng.getrandbits(23))


def _near(rng: random.Random, a: int, spread: int = 30) -> int:
    _s, e, _f = fp32.fields(a)
    return fp32.pack(
        rng.getrandbits(1), max(1, min(254, e + rng.randint(-spread, spread))), rng.getrandbits(23)
    )


def _numpy_add(a: int, b: int) -> int:
    x = np.array([a], dtype=np.uint32).view(np.float32)
    y = np.array([b], dtype=np.uint32).view(np.float32)
    bits = int((x + y).view(np.uint32)[0])
    return 0 if bits == 0x8000_0000 else bits  # x + (-x): this unit returns +0, as RNE does


def test_addition_is_ieee_round_to_nearest_even() -> None:
    rng = random.Random(5)
    for k in range(40_000):
        a = _rand(rng)
        b = _near(rng, a) if k % 2 else _rand(rng)
        if k % 7 == 0:
            b = a ^ (1 << 31)
        got = fp32.add(a, b)
        assert got == fp32.round_rne(fp32.value(a) + fp32.value(b)), (hex(a), hex(b))
        assert got == _numpy_add(a, b), (hex(a), hex(b))


def test_conversion_is_exact() -> None:
    for p in range(-32768, 32768, 97):
        for s in (-32, -5, 0, 7, 31):
            assert fp32.value(fp32.from_int(p, s)) == p * Fraction(2) ** s


@pytest.mark.rtl
def test_rtl_units_equal_the_model() -> None:
    rng = random.Random(9)
    add = build_cxxrtl_model("fp32_add", rtl_top("fp32_add").paths())
    with CxxrtlSimulator(add) as sim:
        for k in range(30_000):
            a = fp32.pack(rng.getrandbits(1), rng.randint(0, 255), rng.getrandbits(23))
            b = _near(rng, a, 28) if k % 3 else (a ^ (1 << 31) if k % 2 else rng.getrandbits(32))
            sim.poke("a", a)
            sim.poke("b", b)
            sim.step()
            assert sim.peek("y") == fp32.add(a, b), (hex(a), hex(b))
    conv = build_cxxrtl_model("fp32_from_int", rtl_top("fp32_from_int").paths())
    with CxxrtlSimulator(conv) as sim:
        for p in range(-32768, 32768, 13):
            for s in (-32, -17, 0, 13, 31):
                sim.poke("p", p & 0xFFFF)
                sim.poke("scale", s & 0x3F)
                sim.step()
                assert sim.peek("y") == fp32.from_int(p, s), (p, s)
