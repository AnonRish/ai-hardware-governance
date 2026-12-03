"""Bit-exact model of the binary32 arithmetic of ``rtl/compute/fp32_add.sv`` and ``fp32_from_int.sv``
(ARCHITECTURE.md §19).

Supported values: normal numbers and zero. A zero exponent field reads as zero (subnormals flush to zero on
input); results that would be subnormal flush to +0; exponent overflow saturates to the largest finite value
of the result's sign (unreachable from the tile's integer-derived operands, but defined). Addition rounds to
nearest, ties to even, exactly as IEEE 754 for every normal result: ``add`` equals ``round_rne(exact sum)``
(``tests/ext_g_verif/test_fp32.py`` checks both that and numpy's float32 on random operands).
"""

from __future__ import annotations

from fractions import Fraction

MASK32 = 0xFFFF_FFFF
BIAS = 127
MAX_FINITE_EXP = 254


def fields(x: int) -> tuple[int, int, int]:
    return (x >> 31) & 1, (x >> 23) & 0xFF, x & 0x7F_FFFF


def pack(sign: int, exp: int, frac: int) -> int:
    return ((sign & 1) << 31) | ((exp & 0xFF) << 23) | (frac & 0x7F_FFFF)


def value(x: int) -> Fraction:
    """The exact value of a supported encoding (zero exponent = zero)."""
    s, e, f = fields(x)
    if e == 0:
        return Fraction(0)
    mag = Fraction((1 << 23) | f) * Fraction(2) ** (e - BIAS - 23)
    return -mag if s else mag


def round_rne(v: Fraction) -> int:
    """The supported encoding nearest to ``v`` (ties to even), with this unit's flush / saturate rules."""
    if v == 0:
        return 0
    sign = int(v < 0)
    mag = -v if sign else v
    exp = mag.numerator.bit_length() - mag.denominator.bit_length()
    if Fraction(2) ** exp > mag:
        exp -= 1
    while Fraction(2) ** (exp + 1) <= mag:
        exp += 1
    scaled = mag / Fraction(2) ** (exp - 23)  # in [2^23, 2^24)
    q, r = divmod(scaled.numerator, scaled.denominator)
    twice = 2 * r
    if twice > scaled.denominator or (twice == scaled.denominator and q & 1):
        q += 1
    if q == 1 << 24:
        q >>= 1
        exp += 1
    e = exp + BIAS
    if e <= 0:
        return 0
    if e > MAX_FINITE_EXP:
        return pack(sign, MAX_FINITE_EXP, 0x7F_FFFF)
    return pack(sign, e, q & 0x7F_FFFF)


def add(a: int, b: int) -> int:  # noqa: PLR0912 - mirrors fp32_add.sv stage by stage
    """The hardware adder, step for step (27-bit significand with guard / round / sticky)."""
    sa, ea, fa = fields(a)
    sb, eb, fb = fields(b)
    ma = ((1 << 23) | fa) if ea else 0
    mb = ((1 << 23) | fb) if eb else 0
    if ea == 0:
        sa, ea = 0, 0
    if eb == 0:
        sb, eb = 0, 0
    # order by magnitude: (ea, ma) >= (eb, mb)
    if (eb, mb) > (ea, ma):
        sa, ea, ma, sb, eb, mb = sb, eb, mb, sa, ea, ma
    if ma == 0:
        return 0
    d = ea - eb
    big = ma << 3
    small_full = mb << 3
    if d >= 27:
        small, sticky = 0, int(mb != 0)
    else:
        small = small_full >> d
        sticky = int((small_full & ((1 << d) - 1)) != 0)
    small |= sticky
    exp = ea
    if sa == sb:
        s = big + small
        if s >> 27:
            s = (s >> 1) | (s & 1)
            exp += 1
    else:
        s = big - small
        if s == 0:
            return 0
        while not (s >> 26) & 1:
            s <<= 1
            exp -= 1
    mant, guard, rest = s >> 3, (s >> 2) & 1, s & 0b11
    if guard and (rest or mant & 1):
        mant += 1
        if mant >> 24:
            mant >>= 1
            exp += 1
    if exp <= 0:
        return 0
    if exp > MAX_FINITE_EXP:
        return pack(sa, MAX_FINITE_EXP, 0x7F_FFFF)
    return pack(sa, exp, mant & 0x7F_FFFF)


def from_int(p: int, scale: int) -> int:
    """``p * 2^scale`` for a signed 16-bit ``p`` and a signed ``scale``; exact (|p| < 2^15 fits the
    significand) unless the exponent leaves the normal range (flush / saturate)."""
    if p == 0:
        return 0
    sign = int(p < 0)
    mag = -p if sign else p
    msb = mag.bit_length() - 1
    exp = BIAS + msb + scale
    frac = (mag << (23 - msb)) & 0x7F_FFFF
    if exp <= 0:
        return 0
    if exp > MAX_FINITE_EXP:
        return pack(sign, MAX_FINITE_EXP, 0x7F_FFFF)
    return pack(sign, exp, frac)
