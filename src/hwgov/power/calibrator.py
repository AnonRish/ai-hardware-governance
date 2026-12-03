"""Counter-only power calibration of ``act_tile`` (ARCHITECTURE.md §18) - ``[CALIBRATED_SIMULATION_ONLY]``.

The model is linear in the attested counters of a window (ACT1 receipt deltas) with non-negative coefficients,
so every coefficient is an energy per counted event:

    E(window) = sum_k beta_k * feature_k(counters)

    features: total_cycles (leakage + always-on clock), clocked_cycles = total - whole_chip_idle (the gated
    clock tree), active_cycles (issue / control), sram_reads, sram_writes, interconnect_flits, mac_ops,
    stall_cycles

Nothing else enters - in particular no workload label: a window's label is only used to report errors per
profile. A fit minimises the squared *relative* error over its windows (each row divided by its measured
energy) under beta >= 0 with the Lawson-Hanson active-set method, in exact rational arithmetic on the Gram
matrix, so a result is reproducible bit for bit.

The calibration runs a fixed, pre-registered schedule, each step fitted on the training windows only:

    0 nameplate   a-priori per-cycle energy from the netlist and the spec's activity factor (no data)
    1 utilisation total_cycles, active_cycles
    2 events      total_cycles, mac_ops, sram_reads, sram_writes, interconnect_flits
    3 gating      + clocked_cycles, stall_cycles
    4 full        + active_cycles

The model that is used (``selected``) is chosen among steps 1-4 by 5-fold cross-validation over the training
seeds (median relative error; ties to fewer features) - training data only. The held-out windows (disjoint
seeds, independent random streams) are scored for every step, for the report, and decide nothing but the
acceptance test: held-out median relative error of the selected model <= 5 %.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from fractions import Fraction

from hwgov.power.dataset import Window
from hwgov.power.model import NetlistPower, PowerSpec, nameplate_energy

FEATURES: dict[str, Callable[[Mapping[str, int]], int]] = {
    "total_cycles": lambda c: c["total_cycles"],
    "clocked_cycles": lambda c: c["total_cycles"] - c["whole_chip_idle_cycles"],
    "active_cycles": lambda c: c["active_cycles"],
    "sram_reads": lambda c: c["sram_reads"],
    "sram_writes": lambda c: c["sram_writes"],
    "interconnect_flits": lambda c: c["interconnect_flits"],
    "mac_ops": lambda c: c["mac_ops"],
    "stall_cycles": lambda c: c["stall_cycles"],
}


@dataclass(frozen=True)
class Iteration:
    number: int
    name: str
    features: tuple[str, ...]  # empty: the nameplate model


_EVENTS = ("total_cycles", "mac_ops", "sram_reads", "sram_writes", "interconnect_flits")
SCHEDULE = (
    Iteration(0, "nameplate", ()),
    Iteration(1, "utilisation", ("total_cycles", "active_cycles")),
    Iteration(2, "events", _EVENTS),
    Iteration(3, "clock gating and stalls", (*_EVENTS, "clocked_cycles", "stall_cycles")),
    Iteration(4, "full", (*_EVENTS, "clocked_cycles", "stall_cycles", "active_cycles")),
)
ACCEPT_HELDOUT_MEDIAN = Fraction(5, 100)
FOLDS = 5

Matrix = list[list[Fraction]]


def _solve(matrix: Matrix, rhs: list[Fraction]) -> list[Fraction]:
    """Gauss-Jordan elimination with exact rationals (raises on a singular system)."""
    n = len(rhs)
    a = [[*row, rhs[i]] for i, row in enumerate(matrix)]
    for col in range(n):
        pivot = next((r for r in range(col, n) if a[r][col] != 0), None)
        if pivot is None:
            raise ArithmeticError("singular normal equations (collinear features)")
        a[col], a[pivot] = a[pivot], a[col]
        p = a[col][col]
        a[col] = [v / p for v in a[col]]
        for r in range(n):
            if r != col and a[r][col] != 0:
                f = a[r][col]
                a[r] = [v - f * w for v, w in zip(a[r], a[col], strict=True)]
    return [a[i][n] for i in range(n)]


def gram(rows: Sequence[Sequence[Fraction]], y: Sequence[Fraction]) -> tuple[Matrix, list[Fraction]]:
    """A^T A and A^T y (additive over rows)."""
    n = len(rows[0])
    g = [[sum((r[i] * r[j] for r in rows), Fraction(0)) for j in range(n)] for i in range(n)]
    c = [sum((r[i] * t for r, t in zip(rows, y, strict=True)), Fraction(0)) for i in range(n)]
    return g, c


def nnls_gram(g: Matrix, c: Sequence[Fraction]) -> list[Fraction]:
    """min ||A x - y||^2 subject to x >= 0, given G = A^T A and c = A^T y (Lawson & Hanson 1974, ch. 23),
    exactly: the gradient is c - G x and each passive-set solve is G[P, P] s = c[P]."""
    n = len(c)
    x = [Fraction(0)] * n
    passive: list[int] = []
    for _ in range(10 * n + 10):
        grad = [c[j] - sum((g[j][k] * x[k] for k in range(n)), Fraction(0)) for j in range(n)]
        candidates = [j for j in range(n) if j not in passive and grad[j] > 0]
        if not candidates:
            return x
        passive.append(max(candidates, key=lambda j: grad[j]))
        while passive:
            sol = _solve([[g[i][j] for j in passive] for i in passive], [c[i] for i in passive])
            s = dict(zip(passive, sol, strict=True))
            if all(v > 0 for v in s.values()):
                x = [s.get(j, Fraction(0)) for j in range(n)]
                break
            alpha = min(x[j] / (x[j] - s[j]) for j in passive if s[j] <= 0)
            x = [x[j] + alpha * (s.get(j, Fraction(0)) - x[j]) for j in range(n)]
            passive = [j for j in passive if x[j] > 0]
    raise ArithmeticError("NNLS did not converge")


def nnls(rows: Sequence[Sequence[Fraction]], y: Sequence[Fraction]) -> list[Fraction]:
    return nnls_gram(*gram(rows, y))


@dataclass(frozen=True)
class CounterModel:
    """E = sum beta_f * feature_f(counters); beta in fJ per event."""

    coefficients: Mapping[str, Fraction]

    def predict(self, counters: Mapping[str, int]) -> Fraction:
        return sum((beta * FEATURES[f](counters) for f, beta in self.coefficients.items()), Fraction(0))


def _rows(windows: Sequence[Window], features: Sequence[str]) -> list[list[Fraction]]:
    return [[Fraction(FEATURES[f](w.counters)) / w.energy.total for f in features] for w in windows]


def fit(windows: Iterable[Window], features: Sequence[str]) -> CounterModel:
    train = list(windows)
    beta = nnls(_rows(train, features), [Fraction(1)] * len(train))
    return CounterModel(dict(zip(features, beta, strict=True)))


def relative_error(predicted: Fraction, measured: Fraction) -> Fraction:
    return abs(predicted - measured) / measured


def median(values: Sequence[Fraction]) -> Fraction:
    s = sorted(values)
    mid = len(s) // 2
    return s[mid] if len(s) % 2 else (s[mid - 1] + s[mid]) / 2


def cross_validation_error(train: Sequence[Window], features: Sequence[str], folds: int = FOLDS) -> Fraction:
    """Median relative error of every training window predicted by a model fitted without its fold (folds of
    whole seeds, so no window is predicted by a model that saw the same random streams)."""
    seeds = sorted({w.seed for w in train})
    rows = _rows(train, features)
    ones = [Fraction(1)] * len(train)
    g_all, c_all = gram(rows, ones)
    errors = []
    for k in range(folds):
        held = set(seeds[k::folds])
        idx = [i for i, w in enumerate(train) if w.seed in held]
        g_k, c_k = gram([rows[i] for i in idx], [ones[i] for i in idx])
        g = [[a - b for a, b in zip(ra, rb, strict=True)] for ra, rb in zip(g_all, g_k, strict=True)]
        c = [a - b for a, b in zip(c_all, c_k, strict=True)]
        model = CounterModel(dict(zip(features, nnls_gram(g, c), strict=True)))
        errors += [relative_error(model.predict(train[i].counters), train[i].energy.total) for i in idx]
    return median(errors)


@dataclass(frozen=True)
class Scores:
    median: Fraction
    p90: Fraction
    maximum: Fraction
    by_profile: Mapping[str, Fraction]  # median per profile label (reporting only)


def score(errors: Sequence[tuple[str, Fraction]]) -> Scores:
    values = sorted(e for _, e in errors)
    by: dict[str, list[Fraction]] = {}
    for label, e in errors:
        by.setdefault(label, []).append(e)
    p90 = values[min(len(values) - 1, (9 * len(values)) // 10)]
    return Scores(median(values), p90, values[-1], {k: median(v) for k, v in sorted(by.items())})


@dataclass(frozen=True)
class IterationResult:
    iteration: Iteration
    model: CounterModel | None  # None for the nameplate model
    train: Scores
    cross_validation: Fraction | None  # None for the nameplate model
    heldout: Scores


@dataclass(frozen=True)
class Calibration:
    results: tuple[IterationResult, ...]
    selected: int  # iteration number chosen by cross-validation on the training seeds
    train_seeds: tuple[int, ...]
    heldout_seeds: tuple[int, ...]

    @property
    def final(self) -> IterationResult:
        return self.results[self.selected]

    @property
    def model(self) -> CounterModel:
        assert self.final.model is not None
        return self.final.model

    @property
    def accepted(self) -> bool:
        return self.final.heldout.median <= ACCEPT_HELDOUT_MEDIAN


def split(windows: Iterable[Window]) -> tuple[list[Window], list[Window]]:
    all_windows = list(windows)
    train = [w for w in all_windows if w.split == "train"]
    heldout = [w for w in all_windows if w.split == "heldout"]
    if {(w.profile, w.seed) for w in train} & {(w.profile, w.seed) for w in heldout}:
        raise ValueError("a (profile, seed) appears in both splits")
    if {w.seed for w in train} & {w.seed for w in heldout}:
        raise ValueError("train and held-out seeds overlap")
    return train, heldout


def calibrate(windows: Iterable[Window], power: NetlistPower, spec: PowerSpec) -> Calibration:
    train, heldout = split(windows)
    results = []
    for it in SCHEDULE:
        model: CounterModel | None = None
        cv: Fraction | None = None
        if it.features:
            model = fit(train, it.features)
            cv = cross_validation_error(train, it.features)

        def predict(w: Window, m: CounterModel | None = model) -> Fraction:
            return m.predict(w.counters) if m is not None else nameplate_energy(power, spec, w.cycles)

        results.append(
            IterationResult(
                it,
                model,
                score([(w.profile, relative_error(predict(w), w.energy.total)) for w in train]),
                cv,
                score([(w.profile, relative_error(predict(w), w.energy.total)) for w in heldout]),
            )
        )
    fitted = [r for r in results if r.cross_validation is not None]
    selected = min(fitted, key=lambda r: (r.cross_validation, len(r.iteration.features))).iteration.number
    return Calibration(
        tuple(results),
        selected,
        tuple(sorted({w.seed for w in train})),
        tuple(sorted({w.seed for w in heldout})),
    )


def residual_tolerance(cal: Calibration) -> Fraction:
    """The power-residual detector's tolerance: twice the selected model's worst *training* error, rounded up
    to a whole percent, at least 5 % (held-out data play no part in it)."""
    return Fraction(max(math.ceil(cal.final.train.maximum * 200), 5), 100)


def _pct(value: Fraction) -> str:
    return f"{float(value) * 100:.2f} %"


def report(cal: Calibration) -> tuple[dict[str, object], str]:
    """The calibration report (JSON document with exact values as strings, and Markdown)."""
    doc: dict[str, object] = {
        "tag": "[CALIBRATED_SIMULATION_ONLY]",
        "train_seeds": list(cal.train_seeds),
        "heldout_seeds": list(cal.heldout_seeds),
        "selected_iteration": cal.selected,
        "accept_heldout_median": str(ACCEPT_HELDOUT_MEDIAN),
        "accepted": cal.accepted,
        "residual_tolerance": str(residual_tolerance(cal)),
        "iterations": [
            {
                "number": r.iteration.number,
                "name": r.iteration.name,
                "features": list(r.iteration.features),
                "coefficients_fj": {k: str(v) for k, v in r.model.coefficients.items()} if r.model else None,
                "cross_validation_median": None if r.cross_validation is None else str(r.cross_validation),
                "train": {
                    "median": str(r.train.median),
                    "p90": str(r.train.p90),
                    "max": str(r.train.maximum),
                },
                "heldout": {
                    "median": str(r.heldout.median),
                    "p90": str(r.heldout.p90),
                    "max": str(r.heldout.maximum),
                    "median_by_profile": {k: str(v) for k, v in r.heldout.by_profile.items()},
                },
            }
            for r in cal.results
        ],
    }
    intro = (
        "Counter-only model (ACT1 counters) fitted to the gate-level switching energy of the synthesized "
        "netlist (`hwgov.power.calibrator`, ARCHITECTURE.md §18). Simulation only: the energies are those of "
        "`specs/power_model.json` applied to generic-gate activity, not silicon measurements."
    )
    verdict = "met" if cal.accepted else "NOT met"
    setup = (
        f"Train seeds {cal.train_seeds[0]}-{cal.train_seeds[-1]}, held-out seeds {cal.heldout_seeds[0]}-"
        f"{cal.heldout_seeds[-1]} (disjoint). Selected by {FOLDS}-fold cross-validation on the training "
        f"seeds: iteration {cal.selected}. Acceptance (held-out median <= {_pct(ACCEPT_HELDOUT_MEDIAN)}): "
        f"**{verdict}**. Residual-detector tolerance: {_pct(residual_tolerance(cal))}."
    )
    columns = ("#", "model", "train median", "train max", "CV median", "held-out median", "held-out p90",
               "held-out max")  # fmt: skip
    header = "| " + " | ".join(columns) + " |"
    lines = [
        "# act_tile power calibration [CALIBRATED_SIMULATION_ONLY]",
        "",
        intro,
        "",
        setup,
        "",
        header,
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in cal.results:
        cv = "-" if r.cross_validation is None else _pct(r.cross_validation)
        mark = " (selected)" if r.iteration.number == cal.selected else ""
        cells = (
            str(r.iteration.number),
            r.iteration.name + mark,
            _pct(r.train.median),
            _pct(r.train.maximum),
            cv,
            _pct(r.heldout.median),
            _pct(r.heldout.p90),
            _pct(r.heldout.maximum),
        )
        lines.append("| " + " | ".join(cells) + " |")
    lines += ["", "Held-out median by profile (selected model):", ""]
    lines += [f"* {k}: {_pct(v)}" for k, v in cal.final.heldout.by_profile.items()]
    lines += ["", "Coefficients of the selected model (energy per counted event):", ""]
    lines += [f"* {k}: {float(v) / 1000:.4f} pJ" for k, v in cal.model.coefficients.items()]
    return doc, "\n".join(lines) + "\n"
