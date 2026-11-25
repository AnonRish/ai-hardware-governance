"""VCAD workload accounting (PAI Steps 1-2, appendices A1 and A3).

A SQLite ledger (standard library ``sqlite3``) of every workload with the Step 1 metadata, exact
heterogeneous-chip aggregation to H100-equivalent hours with *published* conversion ratios (rationals, so the
appendix example reproduces 596M H100e-hours and the 64/2/19/4/4/7 % split exactly), the disclosure buckets,
and the inputs for completeness / power reconciliation and frontier-only scoping.

GPU time is stored as integer chip-seconds; ratios are stored as exact fractions ("233/100"); nothing is
floating point, so ``10^24``-scale FLOP or multi-cluster H100e-hour totals cannot overflow or round.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from fractions import Fraction

from hwgov.annexc.schema import WorkloadClass
from hwgov.vcad.auditing import CapacityRecord, PowerRecord

SECONDS_PER_HOUR = 3_600


class Bucket(Enum):
    """Disclosure categories (PAI Step 2 / the example disclosure)."""

    SERVING_CUSTOMERS = "serving_customers"
    TRAINED_ON = "trained_on"
    SAFEGUARD_CLASSIFIERS = "safeguard_classifiers"
    INTERNAL_INFERENCE_NONCAP = "internal_inference_noncap"
    NON_CAPABILITIES_RND = "non_capabilities_rnd"
    CAPABILITIES_RND = "capabilities_rnd"
    IDLE = "idle"

    @property
    def capabilities(self) -> bool:
        return self in (Bucket.CAPABILITIES_RND, Bucket.TRAINED_ON)


def bucket_for(workload_class: WorkloadClass, *, feeds_training: bool, idle: bool = False) -> Bucket:
    """Map a Supplement C class (+ the trained-on flag) to a disclosure bucket; unknown is capabilities."""
    if idle:
        return Bucket.IDLE
    if workload_class == WorkloadClass.EXTERNAL_INFERENCE:
        return Bucket.TRAINED_ON if feeds_training else Bucket.SERVING_CUSTOMERS
    mapping = {
        WorkloadClass.SAFEGUARD_MONITOR: Bucket.SAFEGUARD_CLASSIFIERS,
        WorkloadClass.INTERNAL_INFERENCE_NONCAP: Bucket.INTERNAL_INFERENCE_NONCAP,
        WorkloadClass.NARROW_PRODUCT_DEV: Bucket.NON_CAPABILITIES_RND,
        WorkloadClass.NON_CAP_SAFETY_RND: Bucket.NON_CAPABILITIES_RND,
    }
    return mapping.get(workload_class, Bucket.CAPABILITIES_RND)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS ratios (gpu_type TEXT PRIMARY KEY, num INTEGER NOT NULL, den INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS workloads (
    id TEXT PRIMARY KEY, workload_type TEXT NOT NULL, user TEXT NOT NULL, gpu_type TEXT NOT NULL,
    start_s INTEGER NOT NULL, end_s INTEGER NOT NULL, chips INTEGER NOT NULL, chip_seconds INTEGER NOT NULL,
    model TEXT, data TEXT, transcript_ref TEXT, zdr INTEGER NOT NULL, feeds_training INTEGER NOT NULL,
    parent TEXT, project TEXT, class INTEGER NOT NULL, idle INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS contracts (
    provider TEXT NOT NULL, gpu_type TEXT NOT NULL, chips INTEGER NOT NULL, start_s INTEGER NOT NULL,
    end_s INTEGER NOT NULL
);
"""

WORKLOAD_TYPES = ("rnd", "external_inference", "internal_inference", "monitoring", "idle")


@dataclass(frozen=True)
class Workload:
    """One row of the Step 1 table."""

    id: str
    workload_type: str
    user: str
    gpu_type: str
    start_s: int
    end_s: int
    chips: int
    workload_class: WorkloadClass
    model: str | None = None
    data: str | None = None
    transcript_ref: str | None = None
    zdr: bool = False
    feeds_training: bool = False
    parent: str | None = None
    project: str | None = None
    idle: bool = False

    @property
    def chip_seconds(self) -> int:
        return (self.end_s - self.start_s) * self.chips


@dataclass(frozen=True)
class PeriodRow:
    """A workload clipped to a reporting period."""

    workload_id: str
    gpu_type: str
    chip_seconds: int
    bucket: Bucket
    project: str


class VcadLedger:
    """SQLite-backed workload accounting for one AI company."""

    def __init__(self, ratios: Mapping[str, Fraction], path: str = ":memory:") -> None:
        self.db = sqlite3.connect(path)
        self.db.executescript(_SCHEMA)
        for gpu_type, ratio in ratios.items():
            self.set_ratio(gpu_type, Fraction(ratio))

    def close(self) -> None:
        self.db.close()

    def set_ratio(self, gpu_type: str, ratio: Fraction) -> None:
        if ratio <= 0:
            raise ValueError("conversion ratios must be positive")
        self.db.execute(
            "INSERT OR REPLACE INTO ratios VALUES (?, ?, ?)", (gpu_type, ratio.numerator, ratio.denominator)
        )

    def ratios(self) -> dict[str, Fraction]:
        return {g: Fraction(n, d) for g, n, d in self.db.execute("SELECT gpu_type, num, den FROM ratios")}

    def log(self, w: Workload) -> None:
        """Insert a workload; every PAI Step 1 field is validated (transcripts only for non-ZDR inference)."""
        if w.workload_type not in WORKLOAD_TYPES:
            raise ValueError(f"unknown workload type {w.workload_type}")
        if (w.workload_type == "idle") != w.idle:
            raise ValueError("only rows of workload type 'idle' may be booked as idle compute")
        if w.end_s <= w.start_s or w.chips <= 0:
            raise ValueError("a workload needs a positive duration and chip count")
        if w.gpu_type not in self.ratios():
            raise ValueError(f"no published conversion ratio for {w.gpu_type}")
        if (
            w.workload_type in ("external_inference", "internal_inference")
            and not w.zdr
            and not w.transcript_ref
        ):
            raise ValueError("non-ZDR inference must reference a stored transcript")
        if w.zdr and w.transcript_ref:
            raise ValueError("ZDR traffic has no stored transcript")
        self.db.execute(
            "INSERT INTO workloads VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                w.id,
                w.workload_type,
                w.user,
                w.gpu_type,
                w.start_s,
                w.end_s,
                w.chips,
                w.chip_seconds,
                w.model,
                w.data,
                w.transcript_ref,
                int(w.zdr),
                int(w.feeds_training),
                w.parent,
                w.project,
                int(w.workload_class),
                int(w.idle),
            ),
        )

    def add_contract(self, provider: str, gpu_type: str, chips: int, start_s: int, end_s: int) -> None:
        self.db.execute(
            "INSERT INTO contracts VALUES (?,?,?,?,?)", (provider, gpu_type, chips, start_s, end_s)
        )

    # ---- aggregation -----------------------------------------------------------------------------------
    def h100e_hours(self, start_s: int, end_s: int) -> dict[Bucket, Fraction]:
        """Exact H100e-hours per bucket for workloads overlapping [start, end) (clipped to the period)."""
        ratios = self.ratios()
        out = {bucket: Fraction(0) for bucket in Bucket}
        rows = self.db.execute(
            "SELECT gpu_type, start_s, end_s, chips, class, feeds_training, idle FROM workloads "
            "WHERE end_s > ? AND start_s < ?",
            (start_s, end_s),
        )
        for gpu_type, w_start, w_end, chips, cls, feeds, idle in rows:
            seconds = (min(w_end, end_s) - max(w_start, start_s)) * chips
            bucket = bucket_for(WorkloadClass(cls), feeds_training=bool(feeds), idle=bool(idle))
            out[bucket] += Fraction(seconds, SECONDS_PER_HOUR) * ratios[gpu_type]
        return out

    def allocation(self, start_s: int, end_s: int) -> dict[Bucket, Fraction]:
        """Share of total H100e-hours per bucket (exact fractions summing to 1)."""
        hours = self.h100e_hours(start_s, end_s)
        total = sum(hours.values(), Fraction(0))
        if total == 0:
            raise ValueError("no compute in the period")
        return {bucket: value / total for bucket, value in hours.items()}

    def capabilities_share(self, start_s: int, end_s: int) -> Fraction:
        return sum(
            (share for b, share in self.allocation(start_s, end_s).items() if b.capabilities), Fraction(0)
        )

    def period_rows(self, start_s: int, end_s: int) -> list[PeriodRow]:
        """Every workload overlapping [start, end), clipped to the period, with its bucket and project."""
        out = []
        for wid, gpu_type, w_start, w_end, chips, cls, feeds, idle, project in self.db.execute(
            "SELECT id, gpu_type, start_s, end_s, chips, class, feeds_training, idle, project FROM workloads "
            "WHERE end_s > ? AND start_s < ? ORDER BY id",
            (start_s, end_s),
        ):
            seconds = (min(w_end, end_s) - max(w_start, start_s)) * chips
            bucket = bucket_for(WorkloadClass(cls), feeds_training=bool(feeds), idle=bool(idle))
            out.append(PeriodRow(wid, gpu_type, seconds, bucket, project or wid))
        return out

    def project_hours(self, start_s: int, end_s: int, bucket: Bucket) -> dict[str, Fraction]:
        """Exact H100e-hours per project within one bucket (the population for compute-weighted sampling)."""
        ratios = self.ratios()
        out: dict[str, Fraction] = {}
        for row in self.period_rows(start_s, end_s):
            if row.bucket == bucket:
                hours = Fraction(row.chip_seconds, SECONDS_PER_HOUR) * ratios[row.gpu_type]
                out[row.project] = out.get(row.project, Fraction(0)) + hours
        return out

    # ---- reconciliation inputs -------------------------------------------------------------------------
    def capacity_records(self, start_s: int, end_s: int) -> list[CapacityRecord]:
        """Contracted vs reported chip-hours per chip type (PAI 3.1 completeness)."""
        contracted: dict[str, Fraction] = {}
        for gpu_type, chips, c_start, c_end in self.db.execute(
            "SELECT gpu_type, chips, start_s, end_s FROM contracts WHERE end_s > ? AND start_s < ?",
            (start_s, end_s),
        ):
            seconds = (min(c_end, end_s) - max(c_start, start_s)) * chips
            contracted[gpu_type] = contracted.get(gpu_type, Fraction(0)) + Fraction(seconds, SECONDS_PER_HOUR)
        active: dict[str, Fraction] = {}
        idle: dict[str, Fraction] = {}
        for gpu_type, w_start, w_end, chips, is_idle in self.db.execute(
            "SELECT gpu_type, start_s, end_s, chips, idle FROM workloads WHERE end_s > ? AND start_s < ?",
            (start_s, end_s),
        ):
            hours = Fraction((min(w_end, end_s) - max(w_start, start_s)) * chips, SECONDS_PER_HOUR)
            target = idle if is_idle else active
            target[gpu_type] = target.get(gpu_type, Fraction(0)) + hours
        return [
            CapacityRecord(
                g, contracted.get(g, Fraction(0)), active.get(g, Fraction(0)), idle.get(g, Fraction(0))
            )
            for g in sorted(set(contracted) | set(active) | set(idle))
        ]

    def power_record(
        self, facility: str, metered_kwh: Fraction, start_s: int, end_s: int, pue: Fraction
    ) -> PowerRecord:
        hours = self.h100e_hours(start_s, end_s)
        idle = hours[Bucket.IDLE]
        active = sum(hours.values(), Fraction(0)) - idle
        return PowerRecord(facility, metered_kwh, active, idle, pue)


@dataclass(frozen=True)
class ScopedCompute:
    """PAI appendix A3: compute a frontier company is responsible for."""

    name: str
    h100e: Fraction
    rented: bool
    operated_externally_for_own_models: bool


def frontier_scope(entries: Iterable[ScopedCompute]) -> tuple[Fraction, list[str]]:
    """Covered H100e: rented compute is in; externally operated serving of the company's models is out."""
    covered = Fraction(0)
    excluded = []
    for e in entries:
        if e.operated_externally_for_own_models:
            excluded.append(e.name)
        else:
            covered += e.h100e
    return covered, excluded
