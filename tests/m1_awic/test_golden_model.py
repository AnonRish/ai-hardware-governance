"""Golden fixed-point model and reference-weight pinning (pure Python, no RTL)."""

from __future__ import annotations

import hashlib
import json
import re

import pytest

from hwgov.awic.model import AwicConfig, AwicGoldenModel, WeightImage, clamp8, dot, rq
from hwgov.awic.weights import TOY_V1_SEED, generate_weights, load_reference, model_dir
from hwgov.sim.toolchain import repo_root


def test_rq_rounding_and_saturation() -> None:
    assert rq(32, 6) == 1  # 0.5 rounds half-up
    assert rq(31, 6) == 0
    assert rq(-32, 6) == 0  # -0.5 rounds up to 0 (floor(x + 0.5))
    assert rq(-33, 6) == -1
    assert rq(10**6, 6) == 127
    assert rq(-(10**6), 6) == -128
    assert clamp8(300) == 127 and clamp8(-300) == -128


def test_dot_rejects_int32_overflow() -> None:
    with pytest.raises(OverflowError):
        dot([2**20] * 4, [2**20] * 4)


def test_reference_weights_are_pinned_everywhere() -> None:
    image = load_reference()
    manifest = json.loads((model_dir() / "manifest.json").read_text(encoding="utf-8"))
    assert image.digest().hex() == manifest["sha256"]
    assert hashlib.sha256((model_dir() / "weights.bin").read_bytes()).hexdigest() == manifest["sha256"]
    # The hardwired reference digest in the AWIC RTL must equal the whitelisted model digest.
    pkg = (repo_root() / "rtl" / "awic" / "awic_load_pkg.sv").read_text(encoding="utf-8")
    match = re.search(r"TOY_V1_DIGEST\s*=\s*256'h([0-9a-f]{64})", pkg)
    assert match is not None and match.group(1) == manifest["sha256"]
    # Regeneration from the recorded seed reproduces the committed image bit for bit.
    assert generate_weights(seed=TOY_V1_SEED).to_bytes() == image.to_bytes()


def test_weight_image_roundtrip_and_layout() -> None:
    cfg = AwicConfig()
    image = load_reference()
    assert len(image.to_bytes()) == cfg.image_bytes == 832
    assert WeightImage.from_bytes(cfg, image.to_bytes()).to_bytes() == image.to_bytes()
    offsets = cfg.offsets()
    assert offsets == {
        "E": 0,
        "P": 128,
        "Wq": 192,
        "Wk": 256,
        "Wv": 320,
        "Wo": 384,
        "W1": 448,
        "W2": 576,
        "Wu": 704,
    }
    with pytest.raises(ValueError, match="832 bytes"):
        WeightImage.from_bytes(cfg, b"\x00" * 831)


def test_golden_model_contract() -> None:
    model = AwicGoldenModel(load_reference())
    cfg = model.config
    for n in range(1, cfg.ctx + 1):
        prompt = [(3 * i + n) % cfg.vocab for i in range(n)]
        out = model.run(prompt)
        assert len(out) == cfg.ctx - n + 1
        assert all(0 <= t < cfg.vocab for t in out)
        assert model.run(prompt) == out  # deterministic
    with pytest.raises(ValueError, match="prompt length"):
        model.run([])
    with pytest.raises(ValueError, match="prompt length"):
        model.run([0] * (cfg.ctx + 1))
    with pytest.raises(ValueError, match="vocabulary"):
        model.run([cfg.vocab])


def test_attention_trace_invariants() -> None:
    model = AwicGoldenModel(load_reference())
    for trace in model.trace([3, 1, 4, 1, 5]):
        # The highest-scoring position always carries the full weight 256 and the normaliser is
        # bounded, so the reciprocal stays in [32, 256] (the RTL relies on 9-bit quotients).
        assert max(trace.exp_weights) == 256
        assert 256 <= sum(trace.exp_weights) <= 256 * len(trace.exp_weights)
        assert 32 <= trace.recip <= 256


def test_different_weights_change_behaviour() -> None:
    reference = AwicGoldenModel(load_reference())
    other = AwicGoldenModel(generate_weights(seed=1))
    prompts = [[1, 2, 3], [0], [7, 7], [15, 3, 9]]
    assert any(reference.run(p) != other.run(p) for p in prompts)
