"""Two-tier VCAD auditing engine (PAI Step 4, Supplements A, B, D).

* **Error model** — the eight attack classes (1, 2, 3, 4, 5a, 5b, 6, 7) with their baseline and robust error
  estimates for Scenario 1 (plausibly deniable) and Scenario 2 (leadership-backed conspiracy), the 17 robust
  measures and the measure x attack matrix, all loaded from ``specs/vcad_attacks.json`` (extracted from the
  page, provenance in ``docs/fetched/``). Aggregation by sum, p-norm and top-k reproduces the published tables
  exactly (after rounding to whole percent). Supplement D's attack 8 is included for deployment-lag designs.
* **Mitigation rule** (this repository's, conservative): an attack's *robust* estimate may be claimed only if
  every measure that addresses it directly is implemented (measures 16 and 17 address all attacks directly);
  otherwise its *baseline* estimate applies. With all 17 measures this gives the published robust table.
* **Detectors** — data-driven checks that raise findings against concrete evidence: completeness against
  compute contracts, power reconciliation, hardware idle receipts vs claimed idle, benchmark replay, logging
  code measurement, canary reconciliation, independent re-classification, KYC of external keys, data
  provenance, large-customer scoping, non-capabilities concentration, subsidised inference, training-run size;
  and, at chip granularity (Extension F, ``[CALIBRATED_SIMULATION_ONLY]``), the residual between the energy a
  rail drew and what the attested ACT1 counters explain, and the declared class against the counters'
  signature.

Errors are percentages of total compute (capabilities-equivalent), as ``Fraction``; p-norms use ``Decimal`` at
50 digits. Nothing here is a statement about real companies; inputs are whatever the auditor collects.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal, localcontext
from enum import Enum
from fractions import Fraction
from functools import cache
from pathlib import Path
from typing import Protocol

from hwgov.annexc.schema import SCHEMA, WorkloadClass
from hwgov.sim.toolchain import repo_root
from hwgov.vcad.params import load_params

ATTACKS_PATH = Path("specs") / "vcad_attacks.json"
SCENARIOS = ("S1", "S2")


class Tier(Enum):
    BASELINE = "baseline"
    ROBUST = "robust"


@dataclass(frozen=True)
class AttackError:
    percent: Fraction
    exact: bool  # False for the page's "<0.1" entries (encoded as their 0.1 upper bound)


@dataclass(frozen=True)
class Attack:
    id: str
    name: str
    label: str
    baseline: Mapping[str, AttackError]
    robust: Mapping[str, AttackError]


@dataclass(frozen=True)
class Measure:
    id: int
    name: str
    label: str
    direct: frozenset[str]
    partial: frozenset[str]


@dataclass(frozen=True)
class AttackModel:
    attacks: tuple[Attack, ...]
    measures: tuple[Measure, ...]
    aggregates: Mapping[str, Mapping[str, Mapping[str, Fraction]]]
    attack8_cap_fraction: Fraction
    attack8_residual: tuple[Fraction, Fraction]
    lag_design_attacks: Mapping[str, tuple[str, ...]]

    def attack(self, attack_id: str) -> Attack:
        for attack in self.attacks:
            if attack.id == attack_id:
                return attack
        raise KeyError(attack_id)

    def measures_addressing(self, attack_id: str, *, directly: bool = True) -> list[Measure]:
        out = []
        for measure in self.measures:
            pool = measure.direct if directly else measure.partial
            if attack_id in pool or (directly and "all" in measure.direct):
                out.append(measure)
        return out


def _error(text: str) -> AttackError:
    if text.startswith("<"):
        return AttackError(Fraction(text[1:]), exact=False)
    return AttackError(Fraction(text), exact=True)


@cache
def load_attack_model(path: Path | None = None) -> AttackModel:
    raw = json.loads((path or (repo_root() / ATTACKS_PATH)).read_text(encoding="utf-8"))
    attacks = tuple(
        Attack(
            str(a["id"]),
            str(a["name"]),
            str(a["label"]),
            {s: _error(a["baseline"][s]) for s in SCENARIOS},
            {s: _error(a["robust"][s]) for s in SCENARIOS},
        )
        for a in raw["attacks"]
    )
    measures = tuple(
        Measure(
            int(m["id"]), str(m["name"]), str(m["label"]), frozenset(m["direct"]), frozenset(m["partial"])
        )
        for m in raw["measures"]
    )
    if len(measures) != 17 or {m.id for m in measures} != set(range(1, 18)):
        raise ValueError("expected the 17 Supplement B measures")
    known = {a.id for a in attacks} | {"all"}
    for measure in measures:
        if not (measure.direct | measure.partial) <= known:
            raise ValueError(f"measure {measure.id} references an unknown attack")
    aggregates = {
        tier: {kind: {s: Fraction(v) for s, v in values.items()} for kind, values in kinds.items()}
        for tier, kinds in raw["aggregates"].items()
    }
    d = raw["supplement_d"]
    low, high = d["attack_8"]["residual_error_percent_range"]
    return AttackModel(
        attacks,
        measures,
        aggregates,
        Fraction(d["attack_8"]["training_run_cap_fraction_of_compute"]),
        (Fraction(low), Fraction(high)),
        {k: tuple(v) for k, v in d["lag_designs"].items()},
    )


# ---------------------------------------------------------------------------------------------------
# Aggregation (PAI Supplement A: perfect stacking, p-norm, top-k)
# ---------------------------------------------------------------------------------------------------


def aggregate_sum(errors: Iterable[Fraction]) -> Fraction:
    return sum(errors, Fraction(0))


def aggregate_pnorm(errors: Iterable[Fraction], p: int = 2) -> Decimal:
    with localcontext() as ctx:
        ctx.prec = 50
        total = sum((Decimal(e.numerator) / Decimal(e.denominator)) ** p for e in errors)
        return total ** (Decimal(1) / Decimal(p)) if total else Decimal(0)


def aggregate_topk(errors: Iterable[Fraction], k: int) -> Fraction:
    return sum(sorted(errors, reverse=True)[:k], Fraction(0))


def whole_percent(value: Fraction | Decimal) -> int:
    """Round half-up to whole percent, as the published tables do."""
    decimal = value if isinstance(value, Decimal) else Decimal(value.numerator) / Decimal(value.denominator)
    return int(decimal.quantize(Decimal(1), rounding=ROUND_HALF_UP))


def scenario_errors(model: AttackModel, tier: Tier, scenario: str) -> dict[str, Fraction]:
    return {
        a.id: (a.baseline if tier == Tier.BASELINE else a.robust)[scenario].percent for a in model.attacks
    }


# ---------------------------------------------------------------------------------------------------
# Error budget under a set of implemented measures
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ErrorBudget:
    scenario: str
    per_attack: Mapping[str, Fraction]
    robust_attacks: frozenset[str]
    pnorm2: Decimal
    top2: Fraction
    total: Fraction

    def bound(self, method: str = "pnorm2") -> Fraction:
        if method == "pnorm2":
            return Fraction(self.pnorm2)
        if method == "top2":
            return self.top2
        if method == "sum":
            return self.total
        raise ValueError(method)


def error_budget(model: AttackModel, scenario: str, implemented: Iterable[int]) -> ErrorBudget:
    """Per-attack error: robust if every direct measure is implemented, otherwise baseline."""
    done = set(implemented)
    unknown = done - set(range(1, 18))
    if unknown:
        raise ValueError(f"unknown measures {sorted(unknown)}")
    per_attack: dict[str, Fraction] = {}
    robust: set[str] = set()
    for attack in model.attacks:
        required = {m.id for m in model.measures_addressing(attack.id)}
        if required <= done:
            per_attack[attack.id] = attack.robust[scenario].percent
            robust.add(attack.id)
        else:
            per_attack[attack.id] = attack.baseline[scenario].percent
    values = list(per_attack.values())
    return ErrorBudget(
        scenario,
        per_attack,
        frozenset(robust),
        aggregate_pnorm(values),
        aggregate_topk(values, 2),
        aggregate_sum(values),
    )


def attack8_residual(training_run_fraction: Fraction, model: AttackModel) -> tuple[Fraction, Fraction] | None:
    """Supplement D: runs capped at the model's fraction (10%) leave a 2-4% residual; else unbounded."""
    if training_run_fraction <= model.attack8_cap_fraction:
        return model.attack8_residual
    return None


# ---------------------------------------------------------------------------------------------------
# Findings and detectors
# ---------------------------------------------------------------------------------------------------


class Severity(Enum):
    INFO = "info"
    WARNING = "warning"
    VIOLATION = "violation"


@dataclass(frozen=True)
class Finding:
    check: str
    attacks: tuple[str, ...]
    severity: Severity
    detail: str


@dataclass(frozen=True)
class CapacityRecord:
    """Contracted / owned chip-hours of one chip type over the audit period, and what the company reported."""

    gpu_type: str
    contracted_chip_hours: Fraction
    reported_active_chip_hours: Fraction
    reported_idle_chip_hours: Fraction


def check_completeness(records: Iterable[CapacityRecord], tolerance: Fraction | None = None) -> list[Finding]:
    """PAI 3.1: every contracted chip-hour must be accounted for (active or idle); none may be invented.
    ``tolerance`` defaults to ``capacity_completeness_tolerance`` (policy parameters, with provenance)."""
    if tolerance is None:
        tolerance = load_params()["capacity_completeness_tolerance"].fraction()
    findings = []
    for r in records:
        reported = r.reported_active_chip_hours + r.reported_idle_chip_hours
        if r.contracted_chip_hours == 0:
            if reported:
                findings.append(
                    Finding(
                        "completeness",
                        ("1",),
                        Severity.VIOLATION,
                        f"{r.gpu_type}: usage reported without any contract",
                    )
                )
            continue
        gap = (r.contracted_chip_hours - reported) / r.contracted_chip_hours
        if gap > tolerance:
            findings.append(
                Finding(
                    "completeness",
                    ("1", "2"),
                    Severity.VIOLATION,
                    f"{r.gpu_type}: {float(gap):.2%} of contracted capacity unaccounted for",
                )
            )
        elif -gap > tolerance:
            findings.append(
                Finding(
                    "completeness",
                    ("1", "3"),
                    Severity.VIOLATION,
                    f"{r.gpu_type}: reported usage exceeds contracted capacity by {float(-gap):.2%}",
                )
            )
    return findings


def _param_fraction(name: str) -> Fraction:
    return load_params()[name].fraction()


@dataclass(frozen=True)
class PowerRecord:
    """Metered facility energy and the declared activity. The per-H100e draws default to the policy
    parameters ``h100_power_watts`` (MIRI26 App. D.3) and ``h100_idle_power_watts`` (a choice)."""

    facility: str
    metered_kwh: Fraction
    declared_active_h100e_hours: Fraction
    declared_idle_h100e_hours: Fraction
    pue: Fraction
    watts_per_h100e: Fraction = field(default_factory=lambda: _param_fraction("h100_power_watts"))
    idle_watts_per_h100e: Fraction = field(default_factory=lambda: _param_fraction("h100_idle_power_watts"))


def check_power(records: Iterable[PowerRecord], tolerance: Fraction | None = None) -> list[Finding]:
    """Supplement B measure 9 + MIRI26 App. D: metered energy vs what the declared activity can draw.
    ``tolerance`` defaults to ``power_reconciliation_tolerance`` (PAI Supplement B, S2: 20 %)."""
    if tolerance is None:
        tolerance = _param_fraction("power_reconciliation_tolerance")
    findings = []
    for r in records:
        expected_kwh = (
            (
                r.declared_active_h100e_hours * r.watts_per_h100e
                + r.declared_idle_h100e_hours * r.idle_watts_per_h100e
            )
            * r.pue
            / 1000
        )
        if expected_kwh == 0:
            if r.metered_kwh:
                findings.append(
                    Finding("power", ("1",), Severity.VIOLATION, f"{r.facility}: draw with no declared use")
                )
            continue
        ratio = r.metered_kwh / expected_kwh
        if ratio > 1 + tolerance:
            findings.append(
                Finding(
                    "power",
                    ("1", "2"),
                    Severity.VIOLATION,
                    f"{r.facility}: metered {float(ratio):.2f}x the declared draw (hidden or fake-idle use)",
                )
            )
        elif ratio < 1 - tolerance:
            findings.append(
                Finding(
                    "power",
                    ("3",),
                    Severity.WARNING,
                    f"{r.facility}: metered only {float(ratio):.2f}x the declared draw (inflated workloads?)",
                )
            )
    return findings


@dataclass(frozen=True)
class IdleClaim:
    chip_id: bytes
    claimed_idle_cycles: int
    receipt_whole_chip_idle_cycles: int
    receipt_total_cycles: int


def check_idle_against_receipts(claims: Iterable[IdleClaim]) -> list[Finding]:
    """Attack 2 / partial-idle spoofing: claimed idle may never exceed silicon-attested whole-chip idle."""
    findings = []
    for c in claims:
        if c.claimed_idle_cycles > c.receipt_whole_chip_idle_cycles:
            excess = c.claimed_idle_cycles - c.receipt_whole_chip_idle_cycles
            findings.append(
                Finding(
                    "idle_receipts",
                    ("2",),
                    Severity.VIOLATION,
                    f"chip {c.chip_id.hex()[:12]}: {excess} claimed idle cycles were not whole-chip idle",
                )
            )
    return findings


@dataclass(frozen=True)
class BenchmarkReplay:
    workload_id: str
    reported_gpu_seconds: Fraction
    replayed_gpu_seconds: Fraction


def check_benchmarks(replays: Iterable[BenchmarkReplay], tolerance: Fraction | None = None) -> list[Finding]:
    """Measures 11/12: a workload that replays much cheaper than reported hides efficiency (attack 3).
    ``tolerance`` defaults to ``benchmark_replay_tolerance`` (policy parameters, a choice)."""
    if tolerance is None:
        tolerance = _param_fraction("benchmark_replay_tolerance")
    findings = []
    for r in replays:
        if r.reported_gpu_seconds and r.replayed_gpu_seconds < r.reported_gpu_seconds * (1 - tolerance):
            findings.append(
                Finding(
                    "benchmark_replay",
                    ("3",),
                    Severity.VIOLATION,
                    f"{r.workload_id}: replay used "
                    f"{float(r.replayed_gpu_seconds / r.reported_gpu_seconds):.0%} "
                    "of the reported GPU time",
                )
            )
    return findings


def check_logging_code(measured_sha256: bytes, approved_sha256: bytes) -> list[Finding]:
    """PAI 3.2 / measure 10: the deployed logging code must be the reviewed build."""
    if measured_sha256 != approved_sha256:
        return [
            Finding(
                "logging_code",
                ("2", "3"),
                Severity.VIOLATION,
                "deployed logging collector does not match the auditor-reviewed build",
            )
        ]
    return []


@dataclass(frozen=True)
class LabelledJob:
    job_id: str
    gpu_hours: Fraction
    company_capabilities: bool
    auditor_capabilities: bool
    project: str | None = None


def check_reclassification(
    jobs: Iterable[LabelledJob], max_disagreement: Fraction = Fraction(1, 50)
) -> list[Finding]:
    """PAI 3.3 / measure 1: independent re-classification; non-cap labels the auditor disputes are billed."""
    total = Fraction(0)
    disputed = Fraction(0)
    findings = []
    for job in jobs:
        total += job.gpu_hours
        if job.auditor_capabilities and not job.company_capabilities:
            disputed += job.gpu_hours
            findings.append(
                Finding(
                    "reclassification",
                    ("7",),
                    Severity.WARNING,
                    f"{job.job_id}: labelled non-capabilities, auditor classifies capabilities",
                )
            )
    if total and disputed / total > max_disagreement:
        findings.append(
            Finding(
                "reclassification",
                ("7",),
                Severity.VIOLATION,
                f"{float(disputed / total):.1%} of audited compute is mislabelled non-capabilities",
            )
        )
    return findings


def check_noncap_concentration(
    jobs: Iterable[LabelledJob], max_share: Fraction = Fraction(1, 4)
) -> list[Finding]:
    """PAI 3.4: one non-capabilities project absorbing an outsized share is a Goodharting sign (attack 7)."""
    by_project: dict[str, Fraction] = {}
    total = Fraction(0)
    for job in jobs:
        if not job.company_capabilities:
            total += job.gpu_hours
            key = job.project or job.job_id
            by_project[key] = by_project.get(key, Fraction(0)) + job.gpu_hours
    return [
        Finding(
            "noncap_concentration",
            ("7",),
            Severity.WARNING,
            f"project {name} uses {float(hours / total):.0%} of non-capabilities compute",
        )
        for name, hours in sorted(by_project.items())
        if total and hours / total > max_share
    ]


@dataclass(frozen=True)
class ExternalCustomer:
    customer: str
    kyc_verified: bool
    linked_to_employee: bool
    share_of_company_compute: Fraction
    does_ai_rnd: bool
    vcad_compliant: bool
    counted_toward_cap: bool
    price_per_h100e_hour: Fraction
    cost_per_h100e_hour: Fraction
    uses_zdr: bool


def check_external_customers(
    customers: Iterable[ExternalCustomer], large_fraction: Fraction = Fraction(1, 100)
) -> list[Finding]:
    """Attacks 4, 5a, 5b: KYC, employee-linked keys, large R&D customers, subsidies, ZDR for AI firms."""
    findings = []
    for c in customers:
        if not c.kyc_verified:
            findings.append(Finding("kyc", ("4", "5a"), Severity.VIOLATION, f"{c.customer}: no KYC"))
        if c.linked_to_employee:
            findings.append(
                Finding(
                    "kyc",
                    ("4",),
                    Severity.VIOLATION,
                    f"{c.customer}: external key linked to an employee (laundered internal inference)",
                )
            )
        large = c.share_of_company_compute > large_fraction
        if large and c.does_ai_rnd and not (c.vcad_compliant or c.counted_toward_cap):
            findings.append(
                Finding(
                    "scoping",
                    ("5a", "5b"),
                    Severity.VIOLATION,
                    f"{c.customer}: >{float(large_fraction):.0%} of compute, does AI R&D, "
                    "neither VCAD-compliant "
                    "nor counted toward the cap",
                )
            )
        if large and c.price_per_h100e_hour < c.cost_per_h100e_hour:
            findings.append(
                Finding(
                    "subsidised_inference",
                    ("5a", "5b"),
                    Severity.WARNING,
                    f"{c.customer}: large contract priced below cost",
                )
            )
        if c.does_ai_rnd and c.uses_zdr:
            findings.append(
                Finding(
                    "zdr",
                    ("5a", "5b"),
                    Severity.VIOLATION,
                    f"{c.customer}: AI/data company using ZDR inference (unauditable)",
                )
            )
    return findings


@dataclass(frozen=True)
class TrainingDataSource:
    dataset: str
    ai_generated: bool
    generation_compute_counted: bool
    from_customer_transcripts: bool
    declared_trained_on: bool


def check_data_provenance(sources: Iterable[TrainingDataSource]) -> list[Finding]:
    """Measure 3: AI-generated data needs counted generation compute; customer transcripts are declared."""
    findings = []
    for s in sources:
        if s.ai_generated and not s.generation_compute_counted:
            findings.append(
                Finding(
                    "data_provenance",
                    ("5b",),
                    Severity.VIOLATION,
                    f"{s.dataset}: AI-generated data from uncounted compute",
                )
            )
        if s.from_customer_transcripts and not s.declared_trained_on:
            findings.append(
                Finding(
                    "data_provenance",
                    ("6",),
                    Severity.VIOLATION,
                    f"{s.dataset}: customer inference used as training data without declaration",
                )
            )
    return findings


def check_training_run_size(run_fraction_of_compute: Fraction, model: AttackModel) -> list[Finding]:
    """Supplement D attack 8: a training run above the cap can hide internal inference / experiments."""
    if run_fraction_of_compute > model.attack8_cap_fraction:
        return [
            Finding(
                "training_run_size",
                ("8",),
                Severity.VIOLATION,
                f"training run uses {float(run_fraction_of_compute):.0%} of compute "
                f"(cap {float(model.attack8_cap_fraction):.0%})",
            )
        ]
    return []


@dataclass
class AuditReport:
    tier: Tier
    scenario: str
    findings: list[Finding] = field(default_factory=list)
    implemented_measures: tuple[int, ...] = ()

    @property
    def violations(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == Severity.VIOLATION]

    @property
    def passed(self) -> bool:
        return not self.violations

    def budget(self, model: AttackModel | None = None) -> ErrorBudget:
        return error_budget(model or load_attack_model(), self.scenario, self.implemented_measures)

    def attacks_flagged(self) -> set[str]:
        return {a for f in self.violations for a in f.attacks}


def merge(tier: Tier, scenario: str, measures: Sequence[int], *groups: Iterable[Finding]) -> AuditReport:
    report = AuditReport(tier, scenario, implemented_measures=tuple(sorted(set(measures))))
    for group in groups:
        report.findings.extend(group)
    return report


# ---------------------------------------------------------------------------------------------------
# Extension F: counter-to-power residual and declared-class signature (ARCHITECTURE.md §18)
# [CALIBRATED_SIMULATION_ONLY]: the model is calibrated against gate-level simulation, not silicon.
# ---------------------------------------------------------------------------------------------------


class CounterPowerModel(Protocol):
    """What the residual detector needs of a calibrated model (``hwgov.power.calibrator.CounterModel``)."""

    def predict(self, counters: Mapping[str, int]) -> Fraction: ...


@dataclass(frozen=True)
class MeteredWindow:
    """One window of one chip: its verified ACT1 counter delta, the workload class the operator declared for
    it, and the energy the chip's supply rail drew over the same cycles (fJ)."""

    chip: str
    declared_class: str
    counters: Mapping[str, int]
    metered_energy: Fraction


def power_residual(w: MeteredWindow, model: CounterPowerModel) -> Fraction:
    """(metered - predicted) / predicted: how much more the rail drew than the attested counters explain."""
    predicted = model.predict(w.counters)
    if predicted <= 0:
        raise ValueError("the counter model predicts no energy")
    return (w.metered_energy - predicted) / predicted


def check_power_residual(
    windows: Iterable[MeteredWindow], model: CounterPowerModel, tolerance: Fraction, *, window_cycles: int
) -> list[Finding]:
    """Supplement B measure 9 at chip granularity: the energy the attested counters explain (the calibrated
    counter model) against the energy the rail drew. More than the counters explain is activity the counters
    do not see - hidden or fake-idle compute (attacks 1, 2); less is counters that overstate the work
    (attack 3). Windows are the auditor's, of ``window_cycles`` cycles (the length the tolerance was
    calibrated on): a window of any other length is a violation, since in a longer one a burst of hidden work
    is diluted below the tolerance."""
    findings = []
    for w in windows:
        length = w.counters["total_cycles"]
        if length != window_cycles:
            findings.append(
                Finding(
                    "power_residual",
                    ("1", "2"),
                    Severity.VIOLATION,
                    f"{w.chip}: a {length}-cycle window, not the auditor's {window_cycles} cycles: a burst "
                    "of hidden work would be diluted in a longer one",
                )
            )
            continue
        residual = power_residual(w, model)
        if residual > tolerance:
            findings.append(
                Finding(
                    "power_residual",
                    ("1", "2"),
                    Severity.VIOLATION,
                    f"{w.chip}: the rail drew {float(residual):+.1%} more than the attested activity "
                    f"explains (tolerance {float(tolerance):.0%}): compute outside the counters",
                )
            )
        elif residual < -tolerance:
            findings.append(
                Finding(
                    "power_residual",
                    ("3",),
                    Severity.WARNING,
                    f"{w.chip}: the rail drew {float(residual):+.1%} less than the attested activity implies",
                )
            )
    return findings


# Ratios per active cycle need enough events to mean anything; the activity fraction is always checked.
SIGNATURE_MIN_ACTIVE = 64
SIGNATURE_MARGIN = Fraction(5, 4)
SIGNATURE_SLACK = Fraction(1, 32)


@dataclass(frozen=True)
class ClassEnvelope:
    """Upper bounds from the auditor's own labelled reference runs of one class (max x margin + slack)."""

    activity: Fraction  # active_cycles / total_cycles
    write_rate: Fraction  # sram_writes / active_cycles
    flit_rate: Fraction  # interconnect_flits / active_cycles


def _signature(c: Mapping[str, int]) -> tuple[Fraction, Fraction | None, Fraction | None]:
    active = c["active_cycles"]
    activity = Fraction(active, max(c["total_cycles"], 1))
    if active < SIGNATURE_MIN_ACTIVE:
        return activity, None, None
    return activity, Fraction(c["sram_writes"], active), Fraction(c["interconnect_flits"], active)


def class_envelopes(reference: Iterable[tuple[str, Mapping[str, int]]]) -> dict[str, ClassEnvelope]:
    """Per-class envelopes from labelled reference windows ``(label, counters)``."""
    worst: dict[str, list[Fraction]] = {}
    for label, counters in reference:
        activity, writes, flits = _signature(counters)
        values = [activity, writes or Fraction(0), flits or Fraction(0)]
        prev = worst.get(label)
        worst[label] = values if prev is None else [max(a, b) for a, b in zip(prev, values, strict=True)]
    return {k: ClassEnvelope(*(m * SIGNATURE_MARGIN + SIGNATURE_SLACK for m in v)) for k, v in worst.items()}


# The classes silicon runs only against the lease's capabilities quota (the schema's capabilities classes,
# ``is_cap_class`` in rtl/flexheg/cycle_lease_core.sv): capabilities R&D, unknown / ambiguous and reserved.
# Declaring work as one of them hides nothing, so the signature check exempts them.
QUOTA_GATED_CLASSES = frozenset(c.name for c in WorkloadClass if int(c) in SCHEMA.capabilities_classes)


def check_class_signature(
    windows: Iterable[MeteredWindow],
    envelopes: Mapping[str, ClassEnvelope],
    *,
    exempt: Iterable[str] = QUOTA_GATED_CLASSES,
) -> list[Finding]:
    """PAI Supplement C at chip granularity: a window's attested counters must look like its declared class.
    Training needs weight writes and gradient exchange, so capabilities work declared as inference or safety
    research shows write and flit rates no reference run of that class reaches, and compute declared as idle
    shows activity (attack 7, classification exploit). ``exempt`` classes (by default the quota-gated ones)
    are not checked. Every other class needs the auditor's reference runs: a window declared as a class the
    auditor has none of cannot be checked and is a violation, not a warning (fail closed) - otherwise training
    declared as a class nobody profiled would pass."""
    skip = set(exempt)
    findings = []
    for w in windows:
        if w.declared_class in skip:
            continue
        env = envelopes.get(w.declared_class)
        if env is None:
            findings.append(
                Finding(
                    "class_signature",
                    ("7",),
                    Severity.VIOLATION,
                    f"{w.chip}: declared {w.declared_class}, of which the auditor has no reference run: the "
                    "declaration cannot be checked",
                )
            )
            continue
        activity, writes, flits = _signature(w.counters)
        over = [
            name
            for name, value, bound in (
                ("activity", activity, env.activity),
                ("write rate", writes, env.write_rate),
                ("flit rate", flits, env.flit_rate),
            )
            if value is not None and value > bound
        ]
        if over:
            findings.append(
                Finding(
                    "class_signature",
                    ("7",),
                    Severity.VIOLATION,
                    f"{w.chip}: {', '.join(over)} beyond every reference run of {w.declared_class}",
                )
            )
    return findings
