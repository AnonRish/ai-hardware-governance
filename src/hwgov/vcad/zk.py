"""Zero-knowledge committed compute ledger for tier-5 disclosures (AIF tier 5: "hardware security plus
software measures such as ZKPs").

Each workload's compute is committed with a **Pedersen commitment** ``C = v*G + r*H`` in the prime-order
subgroup of edwards25519 (RFC 8032 curve; ``H`` derived by hash-to-curve so nobody knows ``log_G H``),
together with a **range proof** that ``0 <= v < 2^bits``: ``v`` is committed bit by bit and every bit
commitment carries a Cramer-Damgard-Schoenmakers OR-proof (Schnorr, Fiat-Shamir with SHA-512) that it commits
to 0 or 1; the value
commitment is ``sum 2^j * C_j``. The company then opens only the **per-bucket aggregate** (total and blinding
sum); the verifier checks ``sum_i C_i == total*G + blinding*H`` per bucket. Result: the disclosed per-bucket
totals provably equal the sum of the committed, non-negative per-workload values, the commitments bind the
ledger before the auditor picks spot checks, and individual workload sizes stay hidden (perfectly hiding).

Scope and honesty: this is a textbook construction implemented with Python integers (not constant-time — the
prover runs on the company's own infrastructure, the verifier only handles public data). It proves arithmetic
consistency of a committed ledger; it does not prove that the ledger is *truthful* about what ran — that is
what the hardware receipts (``hwgov.annexc`` RCP1) and auditing are for. Group arithmetic is cross-checked
against the ``cryptography`` Ed25519 implementation in the tests.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Sequence
from dataclasses import dataclass

# ---------------------------------------------------------------------------------------------------
# edwards25519 (RFC 8032 section 5.1), extended coordinates (X, Y, Z, T)
# ---------------------------------------------------------------------------------------------------

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, -1, P)) % P
_SQRT_M1 = pow(2, (P - 1) // 4, P)

Point = tuple[int, int, int, int]
IDENTITY: Point = (0, 1, 1, 0)

CTX_GENERATOR = b"HWGOV-VCAD-PEDERSEN-H-v1"
CTX_BIT = b"HWGOV-VCAD-RANGE-BIT-v1"
SCHEME = "HWGOV-PEDERSEN-ED25519-RANGE-v1"


class ZkError(ValueError):
    """A commitment, proof or opening failed verification."""


def point_add(p1: Point, p2: Point) -> Point:
    a = (p1[1] - p1[0]) * (p2[1] - p2[0]) % P
    b = (p1[1] + p1[0]) * (p2[1] + p2[0]) % P
    c = 2 * p1[3] * p2[3] * D % P
    d = 2 * p1[2] * p2[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def point_neg(p1: Point) -> Point:
    return (-p1[0] % P, p1[1], p1[2], -p1[3] % P)


def point_mul(k: int, base: Point) -> Point:
    if k < 0:
        raise ValueError("negative scalar")
    acc = IDENTITY
    while k:
        if k & 1:
            acc = point_add(acc, base)
        base = point_add(base, base)
        k >>= 1
    return acc


def point_equal(p1: Point, p2: Point) -> bool:
    return (p1[0] * p2[2] - p2[0] * p1[2]) % P == 0 and (p1[1] * p2[2] - p2[1] * p1[2]) % P == 0


def _recover_x(y: int, sign: int) -> int | None:
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * _SQRT_M1 % P
    if (x * x - x2) % P:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


def encode_point(p1: Point) -> bytes:
    zinv = pow(p1[2], -1, P)
    x, y = p1[0] * zinv % P, p1[1] * zinv % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def decode_point(data: bytes) -> Point:
    """Decode and check membership of the prime-order subgroup (rejects small-order and mixed points)."""
    if len(data) != 32:
        raise ZkError("a point is 32 bytes")
    y = int.from_bytes(data, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        raise ZkError("not a curve point")
    point = (x, y, 1, x * y % P)
    if not point_equal(point_mul(L, point), IDENTITY):
        raise ZkError("point outside the prime-order subgroup")
    return point


def _base_point() -> Point:
    gy = 4 * pow(5, -1, P) % P
    gx = _recover_x(gy, 0)
    if gx is None:
        raise ZkError("the RFC 8032 base point does not decode")
    return (gx, gy, 1, gx * gy % P)


G: Point = _base_point()


def hash_to_point(tag: bytes) -> Point:
    """Try-and-increment hash to the prime-order subgroup (cofactor 8 cleared)."""
    counter = 0
    while True:
        digest = hashlib.sha512(tag + counter.to_bytes(4, "big")).digest()
        y = int.from_bytes(digest[:32], "little") & ((1 << 255) - 1)
        x = _recover_x(y, digest[32] & 1)
        if x is not None:
            point = point_mul(8, (x, y, 1, x * y % P))
            if not point_equal(point, IDENTITY):
                return point
        counter += 1


H: Point = hash_to_point(CTX_GENERATOR)


class _FixedBase:
    """Doubling table for a fixed base: k*B with about popcount(k) additions."""

    def __init__(self, base: Point) -> None:
        table = [base]
        for _ in range(253):
            table.append(point_add(table[-1], table[-1]))
        self.table = table

    def mul(self, k: int) -> Point:
        k %= L
        acc = IDENTITY
        i = 0
        while k:
            if k & 1:
                acc = point_add(acc, self.table[i])
            k >>= 1
            i += 1
        return acc


_G = _FixedBase(G)
_H = _FixedBase(H)


def commit(value: int, blinding: int) -> Point:
    return point_add(_G.mul(value), _H.mul(blinding))


def _scalar(data: bytes) -> int:
    return int.from_bytes(hashlib.sha512(data).digest(), "little") % L


def _random_scalar() -> int:
    return secrets.randbelow(L - 1) + 1


def _s(value: int) -> bytes:
    return value.to_bytes(32, "little")


# ---------------------------------------------------------------------------------------------------
# Bit OR-proofs and range proofs
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class BitProof:
    """Proof that ``commitment`` opens to 0 or 1: (c0, s0) for branch 0, (c1, s1) for branch 1."""

    commitment: bytes
    c0: int
    c1: int
    s0: int
    s1: int


def _bit_challenge(context: bytes, index: int, cb: bytes, r0: Point, r1: Point) -> int:
    return _scalar(
        CTX_BIT
        + len(context).to_bytes(4, "big")
        + context
        + index.to_bytes(2, "big")
        + cb
        + encode_point(r0)
        + encode_point(r1)
    )


def _prove_bit(bit: int, blinding: int, context: bytes, index: int) -> BitProof:
    cb_point = commit(bit, blinding)
    cb = encode_point(cb_point)
    targets = (cb_point, point_add(cb_point, point_neg(G)))  # C (bit 0) and C - G (bit 1), each r*H if true
    k = _random_scalar()
    fake_c, fake_s = _random_scalar(), _random_scalar()
    fake = 1 - bit
    r_fake = point_add(_H.mul(fake_s), point_neg(point_mul(fake_c, targets[fake])))
    r_true = _H.mul(k)
    r0, r1 = (r_true, r_fake) if bit == 0 else (r_fake, r_true)
    c = _bit_challenge(context, index, cb, r0, r1)
    true_c = (c - fake_c) % L
    true_s = (k + true_c * blinding) % L
    if bit == 0:
        return BitProof(cb, true_c, fake_c, true_s, fake_s)
    return BitProof(cb, fake_c, true_c, fake_s, true_s)


def _verify_bit(proof: BitProof, context: bytes, index: int) -> Point:
    for scalar in (proof.c0, proof.c1, proof.s0, proof.s1):
        if not 0 <= scalar < L:
            raise ZkError("non-canonical scalar")
    cb_point = decode_point(proof.commitment)
    targets = (cb_point, point_add(cb_point, point_neg(G)))
    r0 = point_add(_H.mul(proof.s0), point_neg(point_mul(proof.c0, targets[0])))
    r1 = point_add(_H.mul(proof.s1), point_neg(point_mul(proof.c1, targets[1])))
    if (proof.c0 + proof.c1) % L != _bit_challenge(context, index, proof.commitment, r0, r1):
        raise ZkError(f"bit {index}: OR-proof does not verify")
    return cb_point


@dataclass(frozen=True)
class RangeProof:
    bits: tuple[BitProof, ...]


def prove_range(value: int, nbits: int, context: bytes) -> tuple[RangeProof, Point, int]:
    """Commit to ``value`` in ``[0, 2^nbits)``; returns the proof, the value commitment and its blinding."""
    if not 0 <= value < (1 << nbits):
        raise ZkError(f"value outside [0, 2^{nbits})")
    proofs = []
    total_blinding = 0
    for j in range(nbits):
        r = _random_scalar()
        proofs.append(_prove_bit((value >> j) & 1, r, context, j))
        total_blinding = (total_blinding + (r << j)) % L
    proof = RangeProof(tuple(proofs))
    return proof, commit(value, total_blinding), total_blinding


def verify_range(proof: RangeProof, nbits: int, context: bytes) -> Point:
    """Verify every bit proof and return the value commitment sum_j 2^j * C_j."""
    if len(proof.bits) != nbits:
        raise ZkError(f"range proof has {len(proof.bits)} bits, expected {nbits}")
    points = [_verify_bit(bit, context, j) for j, bit in enumerate(proof.bits)]
    acc = IDENTITY
    for point in reversed(points):  # Horner: sum_j 2^j * C_j
        acc = point_add(point_add(acc, acc), point)
    return acc


# ---------------------------------------------------------------------------------------------------
# Committed ledger with per-bucket aggregate openings
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class CommittedWorkload:
    workload_id: str
    bucket: str
    proof: RangeProof


@dataclass(frozen=True)
class BucketOpening:
    bucket: str
    total_units: int
    blinding: int


@dataclass(frozen=True)
class LedgerSecrets:
    """Per-workload openings kept by the company; disclosed only for auditor spot checks."""

    openings: dict[str, tuple[int, int]]  # workload id -> (value, blinding)


def workload_context(ledger_context: bytes, workload_id: str, bucket: str) -> bytes:
    wid = workload_id.encode("utf-8")
    bkt = bucket.encode("utf-8")
    return ledger_context + len(wid).to_bytes(2, "big") + wid + len(bkt).to_bytes(2, "big") + bkt


def max_workloads(nbits: int) -> int:
    """Largest ledger for which a bucket sum of in-range values cannot wrap modulo the group order."""
    return (L - 1) >> nbits


def prove_ledger(
    entries: Sequence[tuple[str, str, int]], nbits: int, ledger_context: bytes
) -> tuple[list[CommittedWorkload], list[BucketOpening], LedgerSecrets]:
    """``entries`` = (workload id, bucket, value in units). Returns commitments, bucket openings, secrets."""
    if len({e[0] for e in entries}) != len(entries):
        raise ZkError("duplicate workload id")
    if len(entries) > max_workloads(nbits):
        raise ZkError("too many workloads for the range width")
    committed = []
    totals: dict[str, tuple[int, int]] = {}
    openings: dict[str, tuple[int, int]] = {}
    for workload_id, bucket, value in entries:
        proof, _, blinding = prove_range(value, nbits, workload_context(ledger_context, workload_id, bucket))
        committed.append(CommittedWorkload(workload_id, bucket, proof))
        total, blind = totals.get(bucket, (0, 0))
        totals[bucket] = (total + value, (blind + blinding) % L)
        openings[workload_id] = (value, blinding)
    bucket_openings = [BucketOpening(b, t, r) for b, (t, r) in sorted(totals.items())]
    return committed, bucket_openings, LedgerSecrets(openings)


def verify_ledger(
    workloads: Sequence[CommittedWorkload],
    openings: Sequence[BucketOpening],
    nbits: int,
    ledger_context: bytes,
) -> dict[str, int]:
    """Verify all range proofs and that every bucket opening matches the sum of that bucket's commitments."""
    if len({w.workload_id for w in workloads}) != len(workloads):
        raise ZkError("duplicate workload id")
    if len(workloads) > max_workloads(nbits):
        raise ZkError("too many workloads for the range width")
    sums: dict[str, Point] = {}
    counts: dict[str, int] = {}
    for w in workloads:
        c = verify_range(w.proof, nbits, workload_context(ledger_context, w.workload_id, w.bucket))
        sums[w.bucket] = point_add(sums.get(w.bucket, IDENTITY), c)
        counts[w.bucket] = counts.get(w.bucket, 0) + 1
    opened = {o.bucket: o for o in openings}
    if len(opened) != len(openings) or set(opened) != set(sums):
        raise ZkError("bucket openings do not match the committed buckets")
    totals = {}
    for bucket, point in sums.items():
        o = opened[bucket]
        # The true sum of in-range values is < counts * 2^nbits < L: only openings in that range are unique.
        if not (0 <= o.total_units <= counts[bucket] * ((1 << nbits) - 1) and 0 <= o.blinding < L):
            raise ZkError(f"{bucket}: opening out of range")
        if not point_equal(point, commit(o.total_units, o.blinding)):
            raise ZkError(f"{bucket}: opening does not match the committed workloads")
        totals[bucket] = o.total_units
    return totals


def verify_workload_opening(
    workload: CommittedWorkload, value: int, blinding: int, nbits: int, ledger_context: bytes
) -> bool:
    """Auditor spot check: a revealed workload value must open that workload's commitment. The opening must
    itself be in range — value in ``[0, 2^nbits)`` (the range the proof covers) and blinding in ``[0, L)`` —
    since a scalar and its residue mod L open the same point (Gate 3 audit finding 13)."""
    if not (0 <= value < (1 << nbits) and 0 <= blinding < L):
        return False
    try:
        c = verify_range(
            workload.proof, nbits, workload_context(ledger_context, workload.workload_id, workload.bucket)
        )
    except ZkError:
        return False
    return point_equal(c, commit(value, blinding))


# ---------------------------------------------------------------------------------------------------
# JSON-friendly encoding (hex, little-endian scalars)
# ---------------------------------------------------------------------------------------------------


def workload_to_json(w: CommittedWorkload) -> dict[str, object]:
    return {
        "id": w.workload_id,
        "bucket": w.bucket,
        "bits": [
            {
                "C": b.commitment.hex(),
                "c0": _s(b.c0).hex(),
                "c1": _s(b.c1).hex(),
                "s0": _s(b.s0).hex(),
                "s1": _s(b.s1).hex(),
            }
            for b in w.proof.bits
        ],
    }


def _hex_scalar(text: object) -> int:
    if not isinstance(text, str) or len(text) != 64:
        raise ZkError("a scalar is 64 hex characters")
    return int.from_bytes(bytes.fromhex(text), "little")


def workload_from_json(obj: dict[str, object]) -> CommittedWorkload:
    bits_raw = obj.get("bits")
    workload_id, bucket = obj.get("id"), obj.get("bucket")
    if not isinstance(bits_raw, list) or not isinstance(workload_id, str) or not isinstance(bucket, str):
        raise ZkError("malformed committed workload")
    bits = []
    for b in bits_raw:
        if not isinstance(b, dict) or not isinstance(b.get("C"), str) or len(b["C"]) != 64:
            raise ZkError("malformed bit proof")
        bits.append(
            BitProof(
                bytes.fromhex(b["C"]),
                _hex_scalar(b.get("c0")),
                _hex_scalar(b.get("c1")),
                _hex_scalar(b.get("s0")),
                _hex_scalar(b.get("s1")),
            )
        )
    return CommittedWorkload(workload_id, bucket, RangeProof(tuple(bits)))


def opening_to_json(o: BucketOpening) -> dict[str, object]:
    return {"bucket": o.bucket, "total_units": str(o.total_units), "blinding": _s(o.blinding).hex()}


def opening_from_json(obj: dict[str, object]) -> BucketOpening:
    bucket, total = obj.get("bucket"), obj.get("total_units")
    if not isinstance(bucket, str) or not isinstance(total, str) or not total.isdigit():
        raise ZkError("malformed bucket opening")
    return BucketOpening(bucket, int(total), _hex_scalar(obj.get("blinding")))
