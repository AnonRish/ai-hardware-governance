"""Policy and simulation parameters with provenance (``specs/vcad_policy_params.json``).

Every empirical number from the Pacing AI material (caps, error ceilings, Cobb-Douglas share, lags, sampling
sizes) is a *configurable* parameter here, never a constant baked into logic; the JSON entry records where it
comes from (``docs/fetched/*.md``) or that it is this repository's choice.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from fractions import Fraction
from functools import cache
from pathlib import Path

from hwgov.sim.toolchain import repo_root

PARAMS_PATH = Path("specs") / "vcad_policy_params.json"


@dataclass(frozen=True)
class Parameter:
    name: str
    value: object
    source: str
    configurable: bool

    def fraction(self) -> Fraction:
        if not isinstance(self.value, (str, int)):
            raise TypeError(f"{self.name} is not a scalar")
        return Fraction(self.value)

    def integer(self) -> int:
        if not isinstance(self.value, int):
            raise TypeError(f"{self.name} is not an integer")
        return self.value

    def fraction_range(self) -> tuple[Fraction, Fraction]:
        if not isinstance(self.value, list) or len(self.value) != 2:
            raise TypeError(f"{self.name} is not a range")
        return Fraction(self.value[0]), Fraction(self.value[1])


@dataclass(frozen=True)
class PolicyParams:
    parameters: Mapping[str, Parameter]
    chip_conversion_ratios: Mapping[str, Fraction]
    reference_trajectories: Mapping[str, object]

    def __getitem__(self, name: str) -> Parameter:
        return self.parameters[name]


@cache
def load_params(path: Path | None = None) -> PolicyParams:
    raw = json.loads((path or (repo_root() / PARAMS_PATH)).read_text(encoding="utf-8"))
    params = {
        name: Parameter(name, entry["value"], str(entry["source"]), bool(entry["configurable"]))
        for name, entry in raw["parameters"].items()
    }
    for parameter in params.values():
        if not parameter.source:
            raise ValueError(f"parameter {parameter.name} has no provenance")
    ratios = {chip: Fraction(value) for chip, value in raw["chip_conversion_ratios"]["ratios"].items()}
    return PolicyParams(params, ratios, raw["reference_trajectories"])
