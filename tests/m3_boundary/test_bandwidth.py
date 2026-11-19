"""Reproduction of MIRI's interconnect-bandwidth worked example (pp. 123-129) and its generalisation."""

from __future__ import annotations

import pytest

from hwgov.interconnect import bandwidth as bw
from hwgov.interconnect.limiter_model import LimiterParams, bytes_per_second


def _close(value: float, stated: float, rel: float) -> bool:
    return abs(value - stated) <= rel * stated


def test_data_parallel_figures() -> None:
    # 812 GB per batch (MIRI's figure implies ~406e9 params; 405e9 gives 810 GB, 0.25 % lower).
    assert bw.gradient_bytes_per_sync() == pytest.approx(810e9)
    assert _close(bw.gradient_bytes_per_sync(), 812e9, 0.01)
    assert round(bw.batch_seconds(), 1) == 6.2
    assert round(bw.training_days()) == 70
    assert _close(bw.data_parallel_bandwidth(), 131e9, 0.01)


def test_token_figures_are_exact() -> None:
    assert bw.token_bandwidth() == 85_000
    assert bw.token_bandwidth(bw.DECODE_TOKENS_PER_S_16GPU) == 17_000
    assert bw.training_token_bytes_per_batch() == 278_528  # "278 KB"
    assert round(bw.training_token_bandwidth() / 1000) == 45
    assert round(bw.gap_factor(bw.data_parallel_bandwidth(), bw.token_bandwidth()) / 1e6, 1) == 1.5


def test_distributed_training_and_recommended_limit() -> None:
    assert _close(bw.distributed_bandwidth(), 13.1e6, 0.01)  # 8.12 GB every 620 s
    assert bw.DILOCO_INNER_STEPS * bw.COMPRESSION == 10_000
    assess = bw.assess_limit()
    assert assess.serves_inference  # 125 KB/s >= 85 KB/s
    assert assess.meets_slowdown_target  # 13.1 MB/s / 125 KB/s ~ 105x
    assert round(assess.training_slowdown) == 104
    assert round(assess.model_load_days) == 75  # "~75 days to load the full Llama model"
    # A limit at the training need would not slow training at all; one below inference would break it.
    assert not bw.assess_limit(13.1e6).meets_slowdown_target
    assert not bw.assess_limit(50_000).serves_inference


def test_pipeline_parallel_figures() -> None:
    assert bw.pipeline_tokens_per_s() == 12.5
    assert bw.pipeline_tokens_per_s(compression=100) == 1_250
    assert round(bw.reference_training_tokens_per_s() / 1e6, 1) == 2.6
    assert 1_900 < bw.reference_training_tokens_per_s() / bw.pipeline_tokens_per_s(compression=100) < 2_100


def test_window_load_and_generalisation() -> None:
    assert round(bw.transfer_seconds(bw.gradient_bytes_per_sync(), bw.WINDOW_BYTES_PER_S), 1) == 16.2
    # Halving precision halves the gradient traffic; doubling pod size halves step time.
    assert bw.data_parallel_bandwidth(bits=8) == pytest.approx(bw.data_parallel_bandwidth() / 2)
    assert bw.batch_seconds(gpus=256) == pytest.approx(bw.batch_seconds() / 2)


def test_rtl_profile_never_exceeds_the_treaty_figures() -> None:
    clock = 250_000_000
    prod = LimiterParams.production(clock)
    assert prod == LimiterParams()  # the RTL defaults are the production profile
    assert 124_900 < bytes_per_second(prod.cap_a2b, clock, prod.frac) <= 125_000
    asym = LimiterParams.asymmetric(clock)
    assert bytes_per_second(asym.cap_b2a, clock, asym.frac) <= 85_000
    assert bytes_per_second(asym.cap_a2b, clock, asym.frac) <= 17_000
    assert bytes_per_second(prod.win_rate, clock, prod.frac) == 50e9
    assert prod.win_spacing == 48 * 3600 * clock
    with pytest.raises(ValueError, match="WIN_CYCLES"):
        LimiterParams(win_cycles=10, win_spacing=5).validate()
