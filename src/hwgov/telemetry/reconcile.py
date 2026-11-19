"""Metered-power and declared-vs-measured FLOP reconciliation (HP §3.3.3; MIRI p. 75 "Power accounting":
"Compare the expected power draw of a data center, based on the type and number of chips, to the actual
power draw to build confidence that there are not undeclared chips").

* Power: chip-reported energy (FlexHEG telemetry of declared chips) x PUE + declared facility base load
  vs the utility meter. A positive discrepancy beyond tolerance indicates undeclared load (hidden chips,
  or firmware under-reporting); a negative one indicates meter or reporting faults.
* FLOP: compute implied by measured utilisation (HFU x peak x time) vs compute declared for the approved
  workload (e.g. 2 x params x tokens for inference served through the router). Excess measured compute
  is undeclared work — the quantity the compute ledger (``hwgov.ledger``) must account for.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from hwgov.telemetry.simulate import Array


@dataclass(frozen=True)
class PowerCheck:
    expected_kwh: float
    metered_kwh: float

    @property
    def discrepancy(self) -> float:
        return (self.metered_kwh - self.expected_kwh) / self.expected_kwh


def reconcile_power(chip_kwh: Array, metered_kwh: Array, pue: float, base_kwh: float,
                    tolerance: float) -> tuple[list[PowerCheck], list[int]]:  # fmt: skip
    """Per-interval checks and the indices whose |discrepancy| exceeds ``tolerance``."""
    checks = [
        PowerCheck(float(c) * pue + base_kwh, float(m)) for c, m in zip(chip_kwh, metered_kwh, strict=True)
    ]
    return checks, [i for i, c in enumerate(checks) if abs(c.discrepancy) > tolerance]


def inference_flop(tokens: float, params: float) -> float:
    """Forward-pass FLOP for ``tokens`` processed by a dense model of ``params`` parameters."""
    return 2.0 * params * tokens


def training_flop(tokens: float, params: float) -> float:
    """6 x params x tokens (forward + backward), MIRI p. 124."""
    return 6.0 * params * tokens


def measured_flop(hfu: Array, hz: int, peak_flops: float) -> float:
    """Executed FLOP implied by per-chip HFU samples."""
    return float(np.sum(hfu)) / hz * peak_flops


@dataclass(frozen=True)
class FlopCheck:
    declared: float
    measured: float
    tolerance: float

    @property
    def excess(self) -> float:
        return self.measured - self.declared * (1.0 + self.tolerance)

    @property
    def flagged(self) -> bool:
        return self.excess > 0.0
