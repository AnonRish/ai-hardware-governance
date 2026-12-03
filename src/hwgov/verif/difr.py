"""DiFR - divergence from reference - for the verification-native tile (ARCHITECTURE.md §19).

In its nondeterministic mode the tile adds the lane products of every MAC step in an order it does not
report, so a verifier cannot demand bit equality. It can demand the next best thing: the result must be a
possible rounding of the committed computation. One accumulation of K MAC steps adds n = 4K exact terms
t = w_i * x_i * 2^s_i (each exactly representable) to +0, every addition rounded to nearest. No partial sum
leaves the normal range: every term is a multiple of 2^-32 and at most 2^45 in magnitude, so every partial
sum is 0 or at least 2^-32, and below 2^69 for n < 2^24 (``gamma`` refuses more). For *any* order of those
additions the rounding error is bounded, and the bound is made tight in two steps:

* every computed partial sum is at most B = (1 + gamma_n) * sum(|t|) in magnitude, with
  gamma_n = n u / (1 - n u) and u = 2^-24 (the standard bound for recursive summation, e.g. Higham, Accuracy
  and Stability of Numerical Algorithms, ch. 4), so each of the n roundings errs by at most half an ulp of B
  and the errors add up: ``bound = n * ulp(B) / 2``;
* if every term is a multiple of 2^m and B < 2^(m+24), every partial sum is a multiple of 2^m below
  2^(m+24) - exactly representable - so no addition rounds in any order and ``bound = 0``: only the exact
  sum passes.

DiFR is the observed divergence in units of that bound: ``score = |result - sum(t)| / bound``. A benign
reordering always scores <= 1 (a theorem, not a tuned threshold); a result computed from other weights or
activations - a 4-bit quantised model, a tampered weight - scores far above it unless its effect on the output
is itself below the rounding bound (then no output-based check can tell it from rounding). Everything is exact
rational arithmetic; the reference is the infinitely precise sum, not another floating-point run.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from fractions import Fraction

from hwgov.verif import fp32

UNIT_ROUNDOFF = Fraction(1, 2**24)


@dataclass(frozen=True)
class MacStep:
    weights: int  # 4 x signed 8-bit, lane i at bits [8i +: 8]
    activations: int  # 4 x signed 8-bit
    scales: int  # 4 x signed 6-bit, lane i at bits [6i +: 6]


def _s(v: int, bits: int) -> int:
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


def terms(steps: Iterable[MacStep]) -> list[Fraction]:
    out = []
    for st in steps:
        for i in range(4):
            w, x, s = (
                _s(st.weights >> (8 * i), 8),
                _s(st.activations >> (8 * i), 8),
                _s(st.scales >> (6 * i), 6),
            )
            out.append(Fraction(w * x) * Fraction(2) ** s)
    return out


def gamma(n: int) -> Fraction:
    nu = n * UNIT_ROUNDOFF
    if nu >= 1:
        raise ValueError("too many additions for the bound")
    return nu / (1 - nu)


def _floor_log2(v: Fraction) -> int:
    e = v.numerator.bit_length() - v.denominator.bit_length()
    while Fraction(2) ** e > v:
        e -= 1
    while Fraction(2) ** (e + 1) <= v:
        e += 1
    return e


def _lowest_power(t: Sequence[Fraction]) -> int | None:
    """The largest m with every term a multiple of 2^m (None if every term is 0)."""
    m: int | None = None
    for v in t:
        if v == 0:
            continue
        num, den = abs(v.numerator), v.denominator  # den is a power of two (the scales are)
        k = (num & -num).bit_length() - 1 - (den.bit_length() - 1)
        m = k if m is None else min(m, k)
    return m


def rounding_bound(t: Sequence[Fraction]) -> Fraction:
    """The largest |result - sum(t)| any order of correctly rounded binary32 additions can produce."""
    n = len(t)
    total = sum((abs(v) for v in t), Fraction(0))
    m = _lowest_power(t)
    if m is None:
        return Fraction(0)
    magnitude = (1 + gamma(n)) * total
    if magnitude < Fraction(2) ** (m + 24):
        return Fraction(0)
    ulp = Fraction(2) ** (_floor_log2(magnitude) - 23)
    return n * ulp / 2


@dataclass(frozen=True)
class Score:
    divergence: Fraction  # |result - exact|
    bound: Fraction  # rounding_bound(terms)
    score: Fraction | None  # divergence / bound (None when the bound is 0: then only an exact result passes)

    @property
    def benign(self) -> bool:
        return self.divergence == 0 if self.score is None else self.score <= 1


def score(result: int, steps: Sequence[MacStep]) -> Score:
    t = terms(steps)
    exact = sum(t, Fraction(0))
    bound = rounding_bound(t)
    divergence = abs(fp32.value(result) - exact)
    return Score(divergence, bound, None if bound == 0 else divergence / bound)


def verdict(results: Iterable[tuple[int, Sequence[MacStep]]]) -> tuple[bool, Fraction]:
    """Accept a batch of (result bits, committed steps) iff every result is a possible rounding; also return
    the largest score (0 if every bound was 0)."""
    worst = Fraction(0)
    ok = True
    for bits, steps in results:
        s = score(bits, steps)
        ok = ok and s.benign
        if s.score is not None:
            worst = max(worst, s.score)
        elif s.divergence:
            worst = max(worst, Fraction(10**9))
    return ok, worst
