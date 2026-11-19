"""Bit-exact golden model of the AWIC fixed-point transformer (contract shared with the RTL).

The arithmetic below is the normative specification from ``ARCHITECTURE.md`` §4.2; the RTL in
``rtl/awic`` and the generated HWIC must reproduce it exactly, cycle-independent. All values are
Python ``int`` so there is no silent overflow: the int32 accumulator bound is checked explicitly.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass, field

INT32_MIN = -(2**31)
INT32_MAX = 2**31 - 1

MATRIX_ORDER = ("E", "P", "Wq", "Wk", "Wv", "Wo", "W1", "W2", "Wu")


def clamp8(value: int) -> int:
    """Saturate to the int8 range."""
    return max(-128, min(127, value))


def rq(acc: int, shift: int) -> int:
    """Round-half-up arithmetic right shift followed by int8 saturation: clamp8((acc + 2^(s-1)) >> s)."""
    return clamp8((acc + (1 << (shift - 1))) >> shift)


def dot(row: Sequence[int], vec: Sequence[int]) -> int:
    acc = sum(w * x for w, x in zip(row, vec, strict=True))
    if not INT32_MIN <= acc <= INT32_MAX:
        raise OverflowError("int32 accumulator overflow (violates the RTL contract)")
    return acc


@dataclass(frozen=True)
class AwicConfig:
    """Architecture parameters (must match the RTL module parameters)."""

    vocab: int = 16
    ctx: int = 8
    d: int = 8
    dh: int = 8
    dff: int = 16
    proj_shift: int = 6
    score_shift: int = 5
    exp_clip: int = 9

    @property
    def tokw(self) -> int:
        return max(1, (self.vocab - 1).bit_length())

    def shapes(self) -> dict[str, tuple[int, int]]:
        return {
            "E": (self.vocab, self.d),
            "P": (self.ctx, self.d),
            "Wq": (self.dh, self.d),
            "Wk": (self.dh, self.d),
            "Wv": (self.dh, self.d),
            "Wo": (self.d, self.dh),
            "W1": (self.dff, self.d),
            "W2": (self.d, self.dff),
            "Wu": (self.vocab, self.d),
        }

    def offsets(self) -> dict[str, int]:
        offsets: dict[str, int] = {}
        cursor = 0
        for name in MATRIX_ORDER:
            rows, cols = self.shapes()[name]
            offsets[name] = cursor
            cursor += rows * cols
        return offsets

    @property
    def image_bytes(self) -> int:
        return sum(r * c for r, c in self.shapes().values())


@dataclass(frozen=True)
class WeightImage:
    """Signed int8 weight matrices laid out row-major in ``MATRIX_ORDER``."""

    config: AwicConfig
    matrices: dict[str, tuple[tuple[int, ...], ...]] = field(default_factory=dict)

    @staticmethod
    def from_bytes(config: AwicConfig, image: bytes) -> WeightImage:
        if len(image) != config.image_bytes:
            raise ValueError(f"weight image must be {config.image_bytes} bytes, got {len(image)}")
        matrices: dict[str, tuple[tuple[int, ...], ...]] = {}
        offsets = config.offsets()
        for name, (rows, cols) in config.shapes().items():
            base = offsets[name]
            matrices[name] = tuple(
                tuple(
                    int.from_bytes(image[base + r * cols + c : base + r * cols + c + 1], "big", signed=True)
                    for c in range(cols)
                )
                for r in range(rows)
            )
        return WeightImage(config, matrices)

    def to_bytes(self) -> bytes:
        out = bytearray()
        for name in MATRIX_ORDER:
            for row in self.matrices[name]:
                for value in row:
                    if not -128 <= value <= 127:
                        raise ValueError(f"{name} entry {value} outside int8")
                    out += (value & 0xFF).to_bytes(1, "big")
        return bytes(out)

    def digest(self) -> bytes:
        return hashlib.sha256(self.to_bytes()).digest()


@dataclass
class PositionTrace:
    """Per-position intermediate values (used only for debugging and co-simulation diagnostics)."""

    position: int
    token: int
    x: list[int]
    q: list[int]
    k: list[int]
    v: list[int]
    scores: list[int]
    exp_weights: list[int]
    recip: int
    attended: list[int]
    h1: list[int]
    f: list[int]
    h2: list[int]
    logits: list[int] | None
    emitted: int | None


class AwicGoldenModel:
    """Greedy-decoding reference implementation of the AWIC datapath."""

    def __init__(self, weights: WeightImage) -> None:
        self.weights = weights
        self.config = weights.config

    def run(self, prompt: Sequence[int]) -> list[int]:
        return [t.emitted for t in self.trace(prompt) if t.emitted is not None]

    def trace(self, prompt: Sequence[int]) -> list[PositionTrace]:
        cfg = self.config
        w = self.weights.matrices
        if not 1 <= len(prompt) <= cfg.ctx:
            raise ValueError(f"prompt length must be in [1, {cfg.ctx}]")
        if any(not 0 <= tok < cfg.vocab for tok in prompt):
            raise ValueError("prompt token outside vocabulary")
        tokens = list(prompt)
        n = len(prompt)
        k_cache: list[list[int]] = []
        v_cache: list[list[int]] = []
        traces: list[PositionTrace] = []
        for t in range(cfg.ctx):
            tok = tokens[t]
            x = [clamp8(w["E"][tok][j] + w["P"][t][j]) for j in range(cfg.d)]
            q = [rq(dot(w["Wq"][i], x), cfg.proj_shift) for i in range(cfg.dh)]
            k = [rq(dot(w["Wk"][i], x), cfg.proj_shift) for i in range(cfg.dh)]
            v = [rq(dot(w["Wv"][i], x), cfg.proj_shift) for i in range(cfg.dh)]
            k_cache.append(k)
            v_cache.append(v)
            scores = [dot(q, k_cache[j]) for j in range(t + 1)]
            peak = max(scores)
            exp_w = [256 >> min((peak - s) >> cfg.score_shift, cfg.exp_clip) for s in scores]
            total = sum(exp_w)
            recip = 65536 // total
            attended = []
            for i in range(cfg.dh):
                acc = sum(exp_w[j] * v_cache[j][i] for j in range(t + 1))
                attended.append(clamp8((acc * recip + 32768) >> 16))
            o = [rq(dot(w["Wo"][i], attended), cfg.proj_shift) for i in range(cfg.d)]
            h1 = [clamp8(x[i] + o[i]) for i in range(cfg.d)]
            f = [max(0, rq(dot(w["W1"][i], h1), cfg.proj_shift)) for i in range(cfg.dff)]
            g = [rq(dot(w["W2"][i], f), cfg.proj_shift) for i in range(cfg.d)]
            h2 = [clamp8(h1[i] + g[i]) for i in range(cfg.d)]
            logits: list[int] | None = None
            emitted: int | None = None
            if t >= n - 1:
                logits = [dot(w["Wu"][i], h2) for i in range(cfg.vocab)]
                emitted = max(range(cfg.vocab), key=lambda i: (logits[i], -i))  # lowest index on ties
                if t + 1 < cfg.ctx:
                    tokens.append(emitted)
            traces.append(
                PositionTrace(t, tok, x, q, k, v, scores, exp_w, recip, attended, h1, f, h2, logits, emitted)
            )
        return traces
