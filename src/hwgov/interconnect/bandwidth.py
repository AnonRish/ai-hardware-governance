"""Distributed-training vs inference bandwidth calculator (MIRI pp. 123-129).

Reproduces the worked Llama-3.1-405B example and generalises it over model size, precision, pod size,
throughput, DiLoCo inner steps, gradient compression, pipeline-parallel activation width and the
interconnect limit. Every function is a closed-form expression of its arguments; the MIRI defaults are
module constants so tests can show exactly which inputs produce which published figure.

Reproduction notes (verified by ``tests/m3_boundary/test_bandwidth.py``):

* MIRI p. 124 states 812 GB of BF16 gradients per batch for "405 billion parameters"; 405e9 x 2 B is
  810 GB (MIRI's 812 GB corresponds to ~406e9 parameters). The calculator uses 405e9 and therefore
  reproduces 812 GB, 131 GB/s and 13.1 MB/s to within 1 %, not exactly.
* 85 KB/s, 17 KB/s, 278 KB per batch, 12.5 and 1,250 tokens/s are reproduced exactly.
"""

from __future__ import annotations

from dataclasses import dataclass

SECONDS_PER_DAY = 86_400

# MIRI's worked example (Llama 3.1 405B; pods of 128 H100s).
LLAMA_PARAMS = 405e9
GRAD_BITS = 16
BATCH_TOKENS_PER_POD = 131_072  # 8,192 tokens x 16 sequences
ACHIEVED_FLOPS_PER_GPU = 400e12
GPUS_PER_POD = 128
GLOBAL_BATCH_TOKENS = 16e6
TOTAL_TRAINING_TOKENS = 15.6e12
VOCAB_BITS = 17  # 2^17 > 128,000
PREFILL_TOKENS_PER_S_16GPU = 5_000
DECODE_TOKENS_PER_S_16GPU = 1_000
MEASURED_GPUS = 16
SEQUENCE_LEN = 8_192
SEQUENCES_PER_POD = 16
LIMIT_BYTES_PER_S = 125_000  # MIRI p. 127 recommendation: 1 Mb/s per direction
WINDOW_BYTES_PER_S = 50e9  # 400 Gb/s maintenance window
DILOCO_INNER_STEPS = 100
COMPRESSION = 100  # CocktailSGD reports 117x; MIRI rounds to 100x and stacks with DiLoCo -> 10,000x
PIPELINE_D_MODEL = 5_000
ACT_BITS = 16


def gradient_bytes_per_sync(params: float = LLAMA_PARAMS, bits: int = GRAD_BITS) -> float:
    """Bytes each data-parallel worker sends (and receives) per gradient synchronisation."""
    return params * bits / 8


def batch_seconds(
    tokens: float = BATCH_TOKENS_PER_POD,
    params: float = LLAMA_PARAMS,
    flops_per_gpu: float = ACHIEVED_FLOPS_PER_GPU,
    gpus: int = GPUS_PER_POD,
) -> float:
    """Training step time: 6 FLOP per token-parameter over the pod's achieved FLOP/s."""
    return tokens * 6 * params / (flops_per_gpu * gpus)


def training_days(
    total_tokens: float = TOTAL_TRAINING_TOKENS, global_batch: float = GLOBAL_BATCH_TOKENS
) -> float:
    """MIRI's sanity check against the reported ~60-day Llama run (computes ~70 days)."""
    return total_tokens / global_batch * batch_seconds() / SECONDS_PER_DAY


def data_parallel_bandwidth(params: float = LLAMA_PARAMS, bits: int = GRAD_BITS) -> float:
    """Bytes/s per direction for synchronous data-parallel training (one sync per batch)."""
    return gradient_bytes_per_sync(params, bits) / batch_seconds(params=params)


def distributed_bandwidth(
    inner_steps: int = DILOCO_INNER_STEPS, compression: float = COMPRESSION, params: float = LLAMA_PARAMS
) -> float:
    """Bytes/s per direction for DiLoCo-style training (sync every ``inner_steps`` batches, overlapped
    with compute) with ``compression``x gradient compression (CocktailSGD-like)."""
    return gradient_bytes_per_sync(params) / compression / (batch_seconds(params=params) * inner_steps)


def token_bandwidth(
    tokens_per_s_measured: float = PREFILL_TOKENS_PER_S_16GPU,
    gpus_measured: int = MEASURED_GPUS,
    gpus_per_pod: int = GPUS_PER_POD,
    bits_per_token: int = VOCAB_BITS,
) -> float:
    """Inference token bytes/s per pod, extrapolated linearly from a measured setup."""
    return tokens_per_s_measured / gpus_measured * gpus_per_pod * bits_per_token / 8


def training_token_bytes_per_batch(
    seq_len: int = SEQUENCE_LEN, sequences: int = SEQUENCES_PER_POD, bits_per_token: int = VOCAB_BITS
) -> float:
    return seq_len * sequences * bits_per_token / 8


def training_token_bandwidth() -> float:
    """Token bytes/s a training pod ingests (MIRI's 45 KB/s cross-check)."""
    return training_token_bytes_per_batch() / batch_seconds()


def gap_factor(training_bps: float, inference_bps: float) -> float:
    return training_bps / inference_bps


def transfer_seconds(nbytes: float, bytes_per_s: float) -> float:
    return nbytes / bytes_per_s


def pipeline_tokens_per_s(
    limit_bytes_per_s: float = LIMIT_BYTES_PER_S,
    d_model: int = PIPELINE_D_MODEL,
    act_bits: int = ACT_BITS,
    compression: float = 1.0,
) -> float:
    """Pipeline-parallel training throughput when every token's activation vector crosses a limited link
    (MIRI p. 129: 125 KB/s x 8 / 16 / 5000 = 12.5 tokens/s; x100 compression -> 1,250)."""
    return limit_bytes_per_s * 8 / act_bits / d_model * compression


def reference_training_tokens_per_s() -> float:
    """Llama global throughput used for the comparison (16M tokens per 6.2 s step)."""
    return GLOBAL_BATCH_TOKENS / batch_seconds()


def overlapped_slowdown(required_bps: float, limit_bps: float) -> float:
    """Step-time multiplier when synchronisation overlaps compute but needs ``required_bps``: the run
    proceeds at ``limit/required`` of its unconstrained speed once communication dominates."""
    return max(1.0, required_bps / limit_bps)


@dataclass(frozen=True)
class LimitAssessment:
    """Whether a per-direction limit sits between the inference need and the training threshold."""

    limit_bps: float
    inference_bps: float
    training_bps: float
    target_slowdown: float

    @property
    def serves_inference(self) -> bool:
        return self.limit_bps >= self.inference_bps

    @property
    def training_slowdown(self) -> float:
        return overlapped_slowdown(self.training_bps, self.limit_bps)

    @property
    def meets_slowdown_target(self) -> bool:
        return self.training_slowdown >= self.target_slowdown * 0.95  # MIRI rounds 104.8x to "100x"

    @property
    def model_load_days(self) -> float:
        return transfer_seconds(gradient_bytes_per_sync(), self.limit_bps) / SECONDS_PER_DAY


def assess_limit(limit_bps: float = LIMIT_BYTES_PER_S, target_slowdown: float = 100.0) -> LimitAssessment:
    return LimitAssessment(limit_bps, token_bandwidth(), distributed_bandwidth(), target_slowdown)
