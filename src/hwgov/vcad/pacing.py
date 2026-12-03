"""Compute-reallocation pacing simulator (AIF "how much slowdown" + "algorithmic overhang"; PAI Supplement D).

Closed-form pieces reproduce the published arithmetic exactly:

* **cap dial** — effective capabilities share = ``min(baseline, cap + exploited error)``; the compute cut is
  ``baseline / effective`` (75 % / (20 % + 6 %) = 2.88, the post's "~3x");
* **Cobb-Douglas** — research output ``C^alpha * L^(1-alpha)``: a cut by ``k`` slows progress ``k^alpha``
  (3^0.5 = 1.73, 3^0.4..0.6 = 1.55..1.93; alpha = 0 -> 1x, alpha = 1 -> 3x);
* **phantom company** — with compute growing ``g`` per year, a permanent cut by ``k`` converges to a fixed
  calendar lag ``ln k / ln g`` (the paced company lands on its phantom copy's trajectory).

The trajectory model (this repository's, documented here; *not* the AI Futures Model, whose runs are kept
only as reference data in ``specs/vcad_policy_params.json``) integrates, in years from the policy start::

    C(t) = g_c^t                                    compute (normalised)
    f(t) = paced share during [start, end) else baseline      (reallocation design)
    R(t) = (f(t) * C(t))^alpha                      research input, labour normalised to 1
    u(t) = 1 + beta * max(0, K(t - lag) - K_ref)    AI R&D feedback from the *internally deployed* model
    dS/dt = kappa * R(t) * u(t)                     algorithmic level (log units); dS/dt(0) = ln g_a
    K(t) = S(t) + ln T(t),  T(t) = C(t) [/ k while a final-run-only cap binds]

``design="final_run_only"`` leaves R&D untouched and caps only final-run compute: capabilities trail by
``ln k`` while algorithms keep improving at full speed, and the gap closes instantly when the cap is lifted
(the *overhang*). ``design="reallocation"`` slows the algorithmic level itself, so lifting the cap does not
restore the original trend. A deployment lag delays the feedback term, slowing progress further (Supplement
D's lag designs; attack 8 is handled in ``hwgov.vcad.auditing``). Caps are *unconditional* (a time window,
AIF's "now") or *conditional* (``trigger_level``: the cap engages, latched, once the capability index reaches
a safety-case trigger — AIF's long-term design).

Arithmetic is ``Decimal`` at 50 significant digits (deterministic; no binary floating point).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from decimal import Decimal, localcontext
from fractions import Fraction
from typing import Any, Literal

from hwgov.vcad.params import PolicyParams, load_params

PRECISION = 50
Design = Literal["reallocation", "final_run_only"]


def _dec(value: Fraction | Decimal | int) -> Decimal:
    if isinstance(value, Fraction):
        return Decimal(value.numerator) / Decimal(value.denominator)
    return Decimal(value)


def effective_capabilities_fraction(baseline: Fraction, cap: Fraction, exploited_error: Fraction) -> Fraction:
    if not (0 < baseline <= 1 and cap > 0 and exploited_error >= 0):
        raise ValueError("fractions out of range")
    return min(baseline, cap + exploited_error)


def compute_cut(baseline: Fraction, cap: Fraction, exploited_error: Fraction) -> Fraction:
    """Factor by which capabilities R&D compute falls (>= 1)."""
    return baseline / effective_capabilities_fraction(baseline, cap, exploited_error)


def cobb_douglas_slowdown(cut: Fraction | Decimal, alpha: Decimal) -> Decimal:
    if not 0 <= alpha <= 1:
        raise ValueError("alpha must lie in [0, 1]")
    with localcontext() as ctx:
        ctx.prec = PRECISION
        return (_dec(cut).ln() * alpha).exp()


def phantom_lag_years(cut: Fraction | Decimal, compute_growth_per_year: Decimal) -> Decimal:
    """Fixed calendar lag a permanent compute cut converges to under exponential compute growth."""
    with localcontext() as ctx:
        ctx.prec = PRECISION
        return _dec(cut).ln() / _dec(compute_growth_per_year).ln()


@dataclass(frozen=True)
class PacingScenario:
    baseline_fraction: Fraction
    cap: Fraction
    exploited_error: Fraction
    alpha: Decimal
    compute_growth: Decimal
    algorithmic_growth: Decimal
    design: Design = "reallocation"
    policy_start: Decimal = Decimal(0)
    policy_end: Decimal | None = None
    feedback_beta: Decimal = Decimal(0)
    feedback_reference: Decimal = Decimal(0)
    deployment_lag_years: Decimal = Decimal(0)
    horizon_years: Decimal = Decimal(6)
    steps_per_year: int = 360
    trigger_level: Decimal | None = None  # conditional cap: engages once capabilities reach this level

    @classmethod
    def from_params(cls, params: PolicyParams | None = None, **overrides: Any) -> PacingScenario:
        """Defaults from ``specs/vcad_policy_params.json`` (cap, error, baseline, alpha, growth rates)."""
        p = params or load_params()
        low_algo, _ = p["algorithmic_progress_per_year"].fraction_range()
        base = cls(
            baseline_fraction=p["baseline_capabilities_fraction"].fraction(),
            cap=p["capabilities_cap_fraction"].fraction(),
            exploited_error=p["robust_error_fraction"].fraction(),
            alpha=_dec(p["cobb_douglas_alpha_central"].fraction()),
            compute_growth=_dec(p["compute_growth_per_year"].fraction()),
            algorithmic_growth=_dec(low_algo),
        )
        return replace(base, **overrides)

    @property
    def cut(self) -> Fraction:
        return compute_cut(self.baseline_fraction, self.cap, self.exploited_error)

    def policy_active(self, t: Decimal, triggered: bool = True) -> bool:
        """Unconditional caps apply inside [start, end); a conditional (safety-case) cap additionally needs
        its capability trigger to have fired (latched: it stays engaged until the cap is lifted)."""
        in_window = t >= self.policy_start and (self.policy_end is None or t < self.policy_end)
        return in_window and (self.trigger_level is None or triggered)


@dataclass(frozen=True)
class Trajectory:
    times: tuple[Decimal, ...]
    unpaced: tuple[Decimal, ...]
    paced: tuple[Decimal, ...]
    scenario: PacingScenario

    def crossing(self, level: Decimal, paced: bool) -> Decimal | None:
        """First time the capability index reaches ``level`` (linear interpolation between steps)."""
        series = self.paced if paced else self.unpaced
        for i in range(1, len(series)):
            if series[i - 1] < level <= series[i]:
                frac = (level - series[i - 1]) / (series[i] - series[i - 1])
                return self.times[i - 1] + frac * (self.times[i] - self.times[i - 1])
        return self.times[0] if series and series[0] >= level else None

    def milestone_delay(self, level: Decimal) -> Decimal | None:
        with localcontext() as ctx:
            ctx.prec = PRECISION
            a, b = self.crossing(level, paced=False), self.crossing(level, paced=True)
            return None if a is None or b is None else b - a

    def gap_at(self, t: Decimal) -> Decimal:
        i = min(range(len(self.times)), key=lambda j: abs(self.times[j] - t))
        return self.unpaced[i] - self.paced[i]


def _run(s: PacingScenario, paced: bool) -> list[Decimal]:
    dt = Decimal(1) / Decimal(s.steps_per_year)
    steps = int(s.horizon_years * s.steps_per_year)
    lag_steps = int((s.deployment_lag_years * s.steps_per_year).to_integral_value())
    ln_gc = s.compute_growth.ln()
    ln_base = _dec(s.baseline_fraction).ln()
    ln_paced = _dec(effective_capabilities_fraction(s.baseline_fraction, s.cap, s.exploited_error)).ln()
    ln_cut = _dec(s.cut).ln()
    kappa = s.algorithmic_growth.ln() / (ln_base * s.alpha).exp()
    algo = Decimal(0)
    capability: list[Decimal] = []
    triggered = False
    for n in range(steps + 1):
        t = n * dt
        if s.trigger_level is not None and algo + ln_gc * t >= s.trigger_level:
            triggered = True  # the safety-case condition is evaluated on the uncapped capability index
        active = paced and s.policy_active(t, triggered)
        ln_train = ln_gc * t - (ln_cut if active and s.design == "final_run_only" else 0)
        capability.append(algo + ln_train)
        ln_share = ln_paced if active and s.design == "reallocation" else ln_base
        research = ((ln_share + ln_gc * (t + dt / 2)) * s.alpha).exp()  # midpoint of the step
        deployed = capability[n - lag_steps] if n >= lag_steps else capability[0]
        uplift = 1 + s.feedback_beta * max(Decimal(0), deployed - s.feedback_reference)
        algo += kappa * research * uplift * dt
    return capability


def simulate(scenario: PacingScenario) -> Trajectory:
    with localcontext() as ctx:
        ctx.prec = PRECISION
        dt = Decimal(1) / Decimal(scenario.steps_per_year)
        steps = int(scenario.horizon_years * scenario.steps_per_year)
        times = tuple(n * dt for n in range(steps + 1))
        return Trajectory(times, tuple(_run(scenario, False)), tuple(_run(scenario, True)), scenario)


def overhang_comparison(scenario: PacingScenario, lift_at: Decimal) -> dict[str, Decimal]:
    """Capability gap just before and just after lifting the cap, for both designs."""
    out = {}
    for design in ("final_run_only", "reallocation"):
        traj = simulate(replace(scenario, design=design, policy_end=lift_at))
        dt = Decimal(1) / Decimal(scenario.steps_per_year)
        out[f"{design}_gap_before_lift"] = traj.gap_at(lift_at - dt)
        out[f"{design}_gap_after_lift"] = traj.gap_at(lift_at + dt)
    return out


def alpha_sweep(cut: Fraction, alphas: Sequence[Decimal]) -> list[tuple[Decimal, Decimal]]:
    return [(a, cobb_douglas_slowdown(cut, a)) for a in alphas]
