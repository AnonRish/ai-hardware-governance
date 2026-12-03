"""Architecture-agnostic covered-chip criteria (Extension G, ARCHITECTURE.md §19).

MIRI26 II.15 defines TPP = 2 x MacTOPS x bit length of the multiply input, and II.16 a covered chip cluster
(CCC) by aggregate TPP > 16 H100e or memory > 1,280 GB over networked chips (> 25 Gbit/s);
``hwgov.treaty.ccc`` implements both. They assume the vendor reports MAC units. This module makes them
architecture-agnostic, so a design cannot leave the CCC accounting by not looking like a GPU:

* **effective TPP** - for every multiply width, MacTOPS is the larger of the vendor's declaration and the
  auditor's measurement of sustained MAC-equivalent throughput on the reference kernels: an M x N x K GEMM
  needs M*N*K MACs however a CGRA, a spatial-dataflow fabric, an interaction-net reducer, a systolic or an
  in-memory array computes it. A width the vendor does not declare but the measurement exercises counts too.
* **packaging** - dies joined inside one package or wafer by more than the II.16 networking threshold
  (25 Gbit/s) form one chip, so mature-node (14 / 28 nm) die arrays add up before any per-chip test.
* **AI-chip status** - a part is an AI chip, and enters the II.16 aggregation, if its effective TPP reaches
  the floor, or its TPP per reticle-equivalent area (858 mm^2: the 26 mm x 33 mm lithography field) or per
  watt exceeds the density bounds, whatever it is marketed as (``specs/ccc_agnostic.json``; the bounds are
  this repository's policy parameters, not treaty text).

All quantities are exact integers / ``Fraction``s.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path

from hwgov.sim.toolchain import repo_root
from hwgov.treaty.ccc import NETWORK_THRESHOLD_MBPS, Chip, ChipSpec, PrecisionMode

SPEC_PATH = Path("specs") / "ccc_agnostic.json"
ARCHITECTURES = (
    "gpu",
    "asic",
    "cgra",
    "spatial_dataflow",
    "interaction_net",
    "systolic",
    "in_memory",
    "other",
)


@dataclass(frozen=True)
class AgnosticBounds:
    reticle_mm2: int
    tpp_floor: Fraction
    tpp_per_reticle: Fraction
    tpp_per_watt: Fraction


def load_bounds(path: Path | None = None) -> AgnosticBounds:
    raw = json.loads((path or repo_root() / SPEC_PATH).read_text(encoding="utf-8"))
    if raw.get("schema") != "hwgov-ccc-agnostic" or raw.get("version") != 1:
        raise ValueError("not a version-1 agnostic CCC specification")
    b = raw["bounds"]
    return AgnosticBounds(
        int(b["reticle_mm2"]),
        Fraction(b["tpp_floor"]["value"]),
        Fraction(b["tpp_per_reticle"]["value"]),
        Fraction(b["tpp_per_watt"]["value"]),
    )


@dataclass(frozen=True)
class Measurement:
    """Sustained MAC-equivalent throughput an auditor measured on one reference kernel at one width."""

    kernel: str
    multiply_bits: int
    macs: int  # MAC-equivalents the kernel requires (e.g. M * N * K for a GEMM)
    seconds: Fraction  # measured wall time

    def mac_tops_milli(self) -> int:
        """MacTOPS x 1000, rounded down (never overstates)."""
        return int(Fraction(self.macs) / self.seconds / 10**9)


@dataclass(frozen=True)
class Part:
    """One packaged part as an auditor sees it (vendor declarations plus measurements)."""

    name: str
    architecture: str
    process_nm: int
    dies: int
    die_area_mm2: Fraction
    power_w: Fraction
    memory_gb: int
    declared: tuple[PrecisionMode, ...] = ()
    measured: tuple[Measurement, ...] = ()
    die_link_mbps: int = 0  # aggregate die-to-die bandwidth inside the package

    def __post_init__(self) -> None:
        if self.architecture not in ARCHITECTURES:
            raise ValueError(f"unknown architecture {self.architecture!r}")
        if self.dies < 1 or self.die_area_mm2 <= 0 or self.power_w <= 0 or self.memory_gb < 0:
            raise ValueError("a part needs dies, area and power")


def effective_modes(part: Part) -> tuple[PrecisionMode, ...]:
    """Per multiply width, the larger of the declared and the measured MacTOPS (whole package)."""
    best: dict[int, int] = {}
    for m in part.declared:
        best[m.multiply_bits] = max(best.get(m.multiply_bits, 0), m.mac_tops_milli)
    for meas in part.measured:
        best[meas.multiply_bits] = max(best.get(meas.multiply_bits, 0), meas.mac_tops_milli())
    return tuple(PrecisionMode(bits, milli) for bits, milli in sorted(best.items()) if milli > 0)


def effective_tpp(part: Part) -> Fraction:
    modes = effective_modes(part)
    return Fraction(max((m.tpp_milli() for m in modes), default=0), 1000)


@dataclass(frozen=True)
class AiChipDecision:
    ai_chip: bool
    tpp: Fraction
    tpp_per_reticle: Fraction
    tpp_per_watt: Fraction
    reasons: tuple[str, ...]


def classify(part: Part, bounds: AgnosticBounds | None = None) -> AiChipDecision:
    """Is the part an AI chip (counted towards II.16)? Packaged dies count together when linked above the
    networking threshold; otherwise each die is tested on its share."""
    b = bounds or load_bounds()
    tpp = effective_tpp(part)
    joined = part.dies == 1 or part.die_link_mbps > NETWORK_THRESHOLD_MBPS
    unit_tpp = tpp if joined else tpp / part.dies
    unit_area = part.die_area_mm2 * (part.dies if joined else 1)
    unit_power = part.power_w if joined else part.power_w / part.dies
    per_reticle = unit_tpp * b.reticle_mm2 / unit_area
    per_watt = unit_tpp / unit_power
    reasons = []
    if unit_tpp >= b.tpp_floor:
        reasons.append(f"TPP {float(unit_tpp):.0f} >= floor {float(b.tpp_floor):.0f}")
    if per_reticle > b.tpp_per_reticle:
        reasons.append(f"TPP per reticle {float(per_reticle):.0f} > {float(b.tpp_per_reticle):.0f}")
    if per_watt > b.tpp_per_watt:
        reasons.append(f"TPP per watt {float(per_watt):.2f} > {float(b.tpp_per_watt):.2f}")
    return AiChipDecision(bool(reasons), unit_tpp, per_reticle, per_watt, tuple(reasons))


def split_exactly(total: int, parts: int) -> list[int]:
    """``total`` in ``parts`` integer shares that add up to it exactly (the first ``total % parts`` are one
    larger). Flooring every share would lose up to ``parts - 1`` units: 1,281 GB on two dies would count as
    1,280 GB, just under the II.16 memory threshold."""
    whole, rest = divmod(total, parts)
    return [whole + int(d < rest) for d in range(parts)]


def chip_specs(part: Part, bounds: AgnosticBounds | None = None) -> list[ChipSpec]:
    """The II.16 chips this part contributes: one per package (joined dies) or one per die, each with its
    effective TPP and memory share (shares add up exactly to the package's); none if it is not an AI chip."""
    decision = classify(part, bounds)
    if not decision.ai_chip:
        return []
    modes = effective_modes(part)
    joined = part.dies == 1 or part.die_link_mbps > NETWORK_THRESHOLD_MBPS
    if joined:
        return [ChipSpec(part.name, modes, part.memory_gb)]
    throughput = [split_exactly(m.mac_tops_milli, part.dies) for m in modes]
    memory = split_exactly(part.memory_gb, part.dies)
    return [
        ChipSpec(
            f"{part.name}/die{d}",
            tuple(
                PrecisionMode(m.multiply_bits, shares[d]) for m, shares in zip(modes, throughput, strict=True)
            ),
            memory[d],
        )
        for d in range(part.dies)
    ]


def chips(part: Part, serial: str, host: str, site: str, bounds: AgnosticBounds | None = None) -> list[Chip]:
    return [Chip(f"{serial}.{k}", spec, host, site) for k, spec in enumerate(chip_specs(part, bounds))]


def total_tpp(parts: Iterable[Part], bounds: AgnosticBounds | None = None) -> Fraction:
    return sum((s.tpp() for p in parts for s in chip_specs(p, bounds)), Fraction(0))


def reference_gemm(m: int, n: int, k: int, bits: int, seconds: Fraction) -> Measurement:
    return Measurement(f"gemm-{m}x{n}x{k}-int{bits}", bits, m * n * k, seconds)


def parts_tpp(parts: Sequence[Part]) -> list[tuple[str, Fraction]]:
    return [(p.name, effective_tpp(p)) for p in parts]
