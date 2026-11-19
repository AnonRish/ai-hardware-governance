"""Workload detectors over aggregate chip telemetry (MIRI pp. 91-92).

* :func:`synchrony` — mean pairwise correlation of tensor-parallel-group power: data-parallel training
  moves every group together; independently served inference requests do not.
* :func:`periodicity` — prominence of the strongest autocorrelation peak (relative to the preceding trough):
  training steps repeat at a fixed period; request service is irregular.
* :func:`synchronous_start` — "many chips doing nothing, which then suddenly begin processing inputs"
  (MIRI p. 91). MIRI notes this is spoofable "by slowly adding more servers"; the staggered-start test
  demonstrates exactly that evasion, which is why it is only one input next to the baseline signatures.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from hwgov.telemetry.simulate import DEFAULT_CHIP, Array, ChipModel


def group_means(series: Array, groups: int) -> Array:
    return series.reshape(groups, -1, series.shape[1]).mean(axis=1)


def synchrony(power: Array, groups: int) -> float:
    """Mean pairwise Pearson correlation between group-mean power series (0 = independent, 1 = lockstep)."""
    g = group_means(power, groups)
    g = g - g.mean(axis=1, keepdims=True)
    norms = np.linalg.norm(g, axis=1)
    norms[norms == 0] = 1.0
    corr = (g @ g.T) / np.outer(norms, norms)
    upper = corr[np.triu_indices(groups, 1)]
    return float(upper.mean())


def periodicity(series: Array, hz: int, min_lag_s: float = 1.0, max_lag_s: float = 20.0) -> float:
    """Largest autocorrelation peak prominence over the lag range (a periodic signal scores near 1+;
    a smoothly decorrelating random process scores near 0)."""
    x = series - series.mean()
    energy = float(x @ x)
    if energy <= 0.0:
        return 0.0
    n = len(x)
    spectrum = np.fft.rfft(x, 2 * n)
    ac = np.fft.irfft(spectrum * np.conj(spectrum))[:n] / energy
    lo, hi = max(int(min_lag_s * hz), 1), min(int(max_lag_s * hz), n - 2)
    if hi < lo:
        return 0.0
    trough = np.minimum.accumulate(ac[1 : hi + 1])  # trough[k - 1] = min(ac[1..k])
    k = np.arange(lo, hi + 1)
    is_peak = (ac[k] > ac[k - 1]) & (ac[k] >= ac[k + 1])
    if not is_peak.any():
        return 0.0
    return float((ac[k] - trough[k - 1])[is_peak].max())


def group_periodicity(power: Array, groups: int, hz: int) -> float:
    """Mean per-group periodicity: catches step regularity even in deliberately desynchronised groups."""
    return float(np.mean([periodicity(g, hz) for g in group_means(power, groups)]))


def onset_times(power: Array, hz: int, threshold_w: float, sustain_s: float = 0.25) -> Array:
    """Per chip: first time (s) power stays above ``threshold_w`` for ``sustain_s``; ``inf`` if never."""
    above = power > threshold_w
    run = max(int(sustain_s * hz), 1)
    kernel = np.ones(run)
    out = np.full(power.shape[0], np.inf)
    for i, row in enumerate(above):
        sustained = np.flatnonzero(np.convolve(row.astype(float), kernel, mode="valid") >= run)
        if sustained.size:
            out[i] = sustained[0] / hz
    return out


@dataclass(frozen=True)
class StartEvent:
    detected: bool
    max_fraction: float  # largest fraction of chips whose onsets fall inside one window
    at_s: float


def synchronous_start(power: Array, hz: int, chip: ChipModel = DEFAULT_CHIP, window_s: float = 2.0,
                      fraction: float = 0.5) -> StartEvent:  # fmt: skip
    """Flag when at least ``fraction`` of the chips start within ``window_s`` seconds of each other."""
    threshold = chip.idle_w + 0.3 * (chip.tdp_w - chip.idle_w)
    starts = np.sort(onset_times(power, hz, threshold))
    starts = starts[np.isfinite(starts)]
    best, at = 0, 0.0
    hi = 0
    for lo in range(len(starts)):
        while hi < len(starts) and starts[hi] - starts[lo] <= window_s:
            hi += 1
        if hi - lo > best:
            best, at = hi - lo, float(starts[lo])
    share = best / power.shape[0]
    return StartEvent(share >= fraction, share, at)
