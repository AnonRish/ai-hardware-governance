"""Baseline workload signatures (MIRI p. 27/36: "an inspector could take measurements of some chips'
power draw while reviewing code ... this creates a baseline, or signature ... Later, the inspector would
only monitor the power draw to ensure it is sufficiently close to the baseline").

A signature is fitted on telemetry windows recorded while inspectors verify (with temporary code access)
that the chips run an approved workload. Later windows are scored by shrinkage-regularised Mahalanobis
distance; the acceptance threshold is a split-conformal quantile of held-out calibration scores, so for
exchangeable approved windows the false-positive rate is at most ``alpha`` in expectation. Anything not
accepted by some approved signature is flagged — the classifier never has to recognise "training" as such.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

import numpy as np

from hwgov.telemetry.detectors import group_periodicity, synchrony
from hwgov.telemetry.simulate import DEFAULT_CHIP, Array, ChipModel, Telemetry

FEATURE_NAMES = (
    "hfu_mean",
    "power_norm",
    "mem_mean",
    "hfu_spread",
    "power_cv",
    "synchrony",
    "group_periodicity",
    "mem_per_hfu",
    "log_net",
)


def features(tel: Telemetry, chip: ChipModel = DEFAULT_CHIP) -> Array:
    """Window feature vector (see ``FEATURE_NAMES``)."""
    shape = tel.shape
    pod_power = tel.power.mean(axis=0)
    hfu_mean = float(tel.hfu.mean())
    mem_mean = float(tel.mem.mean())
    p10, p90 = np.percentile(tel.hfu, [10, 90])
    return np.array(
        [
            hfu_mean,
            float(pod_power.mean()) / chip.tdp_w,
            mem_mean,
            float(p90 - p10),
            float(pod_power.std() / max(pod_power.mean(), 1e-9)),
            synchrony(tel.power, shape.groups),
            group_periodicity(tel.power, shape.groups, shape.hz),
            mem_mean / (hfu_mean + 0.05),
            math.log10(1.0 + float(tel.net.mean())),
        ]
    )


@dataclass(frozen=True)
class Signature:
    name: str
    mean: Array
    precision: Array
    threshold: float
    alpha: float
    n_fit: int
    n_cal: int

    def distance(self, x: Array) -> float:
        d = x - self.mean
        return float(math.sqrt(max(float(d @ self.precision @ d), 0.0)))

    def accepts(self, x: Array) -> bool:
        return self.distance(x) <= self.threshold


def calibrate(name: str, fit: Array, cal: Array, alpha: float, shrinkage: float = 0.1) -> Signature:
    """Fit mean/covariance on ``fit`` windows; set the threshold from ``cal`` windows (split conformal)."""
    if fit.shape[0] <= fit.shape[1]:
        raise ValueError("need more fitting windows than features")
    mean = fit.mean(axis=0)
    cov = np.cov(fit, rowvar=False)
    diag = np.diag(np.diag(cov))
    shrunk = (1.0 - shrinkage) * cov + shrinkage * diag + 1e-9 * np.eye(len(mean))
    precision = np.linalg.inv(shrunk)
    m = cal.shape[0]
    k = math.ceil((m + 1) * (1.0 - alpha))
    if k > m:
        raise ValueError(f"need at least {math.ceil(1 / alpha) - 1} calibration windows for alpha={alpha}")
    provisional = Signature(name, mean, precision, math.inf, alpha, fit.shape[0], m)
    scores = np.sort([provisional.distance(x) for x in cal])
    return Signature(name, mean, precision, float(scores[k - 1]), alpha, fit.shape[0], m)


@dataclass
class SignatureLibrary:
    approved: dict[str, Signature]

    def classify(self, x: Array) -> str | None:
        """Name of the closest accepting approved signature, or ``None`` (flag for investigation)."""
        accepting = [(s.distance(x) / s.threshold, name) for name, s in self.approved.items() if s.accepts(x)]
        return min(accepting)[1] if accepting else None
