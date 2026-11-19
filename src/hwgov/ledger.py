"""Treaty compute ledger (HP §3.2.3 and §6.2-6.5; MIRI p. 33 recomputation accounting).

* Fleet thresholds  F_x(t) = rho_x * beta_x * C_F(t) / (T_x * U_F)  in H100e (989 TFLOP/s),
  with research overhead  rho = (1 - beta^-1) / (1 - 10^-delta) * rho_F  for a program that bridges a
  multiple ``beta`` of the frozen frontier in blind leaps of ``delta`` orders of magnitude, and
  rho_F = g^(-4/12) / 0.096 from the 4.5x/yr frontier growth and the 9.6 % final-run share.
* Ledgers  L_E(s) = sum_c pi_E * tau_E * K0  and  L_B(s) = sum_c pi_B * tau_B * K0, certified against
  alpha_E * F_E(t) and alpha_B * F_B(t), carried as intervals (low, high) so uncertainty is explicit and
  certification uses the high end.
* Erosion: C_F(t) = C_F(0) / gain^t for an annual training-efficiency gain; headroom in orders of
  magnitude = log10(alpha * F / K); durability (years) = headroom / log10(gain).
* Census: K_M(s) = sum_h mu(h) Q(h, s) + D(h, s); dark-compute scenarios (HC / LC / NC).
* Inference-only fleets: breakout contribution phi * fleet (pi_B = tau_B = 1); a budget b of the
  breakout allowance serves b / phi H100e of inference demand.
* Recomputation: executed FLOP may exceed the declared model FLOP by an *allowed* recomputation factor
  (MIRI: "claim ... 10^25 FLOP, but the chips actually did 1.5*10^25"); anything beyond is unexplained.

Reproduction notes (``tests/m4_location_fab_ledger/test_ledger.py``): the HP text rounds intermediate
values (rho_E "= 11", rho_B "= 12", U_F "= 0.21") but its downstream figures (alpha_B F_B = 44M H100e,
0.034 % / 0.064 % / 0.17 % / 0.57 % of F_B) use the unrounded chain, i.e. U_F = harmonic mean = 0.2128,
F_E(0) = 6.38M and F_B(0) = 176M; the module defaults to that unrounded chain.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

H100E_FLOPS = 989e12  # HP: 989 TFLOP/s dense BF16
SECONDS_PER_YEAR = 365.25 * 86_400
H100E_FLOP_PER_YEAR = H100E_FLOPS * SECONDS_PER_YEAR  # ~3.1e22
FRONTIER_GROWTH_G = 4.5
FINAL_RUN_SHARE = 0.096
BLIND_LEAP_DELTA = 1 / 3
C_F0 = 2e27
BETA_E, BETA_B = 10.0, 100.0
T_E, T_B = 5.0, 2.0
ALPHA = 0.25


def harmonic_utilization(pre: float = 0.40, post: float = 0.125, pre_share: float = 0.60) -> float:
    """FLOP-weighted harmonic mean of pre-/post-training utilisation (HP: 0.40, 0.125, 60/40 -> 0.21)."""
    return 1.0 / (pre_share / pre + (1.0 - pre_share) / post)


U_F = harmonic_utilization()


def rho_frontier(
    g: float = FRONTIER_GROWTH_G, share: float = FINAL_RUN_SHARE, lag_months: float = 4
) -> float:
    return float(g ** (-lag_months / 12) / share)


def research_overhead(beta: float, delta: float = BLIND_LEAP_DELTA, rho_f: float | None = None) -> float:
    """rho = (1 - beta^-1)/(1 - beta^(-1/n)) rho_F with n = log10(beta)/delta (fractional n allowed)."""
    rf = rho_frontier() if rho_f is None else rho_f
    n = math.log10(beta) / delta
    if n <= 1.0:
        return rf  # a single leap: present-day overhead
    return float((1.0 - 1.0 / beta) / (1.0 - 10.0 ** (-delta)) * rf)


def frontier_budget(t_years: float, annual_gain: float, c_f0: float = C_F0) -> float:
    """Frozen-frontier training budget eroded by post-pause training-efficiency gains."""
    return float(c_f0 / annual_gain**t_years)


def fleet_threshold(beta: float, horizon_years: float, c_f: float = C_F0, u_f: float = U_F) -> float:
    """F_x in H100e."""
    return research_overhead(beta) * beta * c_f / (horizon_years * u_f * H100E_FLOP_PER_YEAR)


def evasion_threshold(c_f: float = C_F0) -> float:
    return fleet_threshold(BETA_E, T_E, c_f)


def breakout_threshold(c_f: float = C_F0) -> float:
    return fleet_threshold(BETA_B, T_B, c_f)


@dataclass(frozen=True)
class Interval:
    low: float
    high: float

    def __post_init__(self) -> None:
        if not 0 <= self.low <= self.high:
            raise ValueError("interval must satisfy 0 <= low <= high")

    @staticmethod
    def exact(x: float) -> Interval:
        return Interval(x, x)

    def __add__(self, other: Interval) -> Interval:
        return Interval(self.low + other.low, self.high + other.high)

    def scale(self, *factors: Interval) -> Interval:
        lo, hi = self.low, self.high
        for f in factors:
            lo, hi = lo * f.low, hi * f.high
        return Interval(lo, hi)


@dataclass(frozen=True)
class ComputeSource:
    """One ledger line K0(c, s) with political (pi) and technical (tau) discounts per threat model."""

    name: str
    k0: Interval
    pi_e: Interval
    tau_e: Interval
    pi_b: Interval
    tau_b: Interval

    @property
    def k_e(self) -> Interval:
        return self.k0.scale(self.pi_e, self.tau_e)

    @property
    def k_b(self) -> Interval:
        return self.k0.scale(self.pi_b, self.tau_b)


def source(name: str, k0: float, *, pi_e: float, tau_e: float, pi_b: float, tau_b: float) -> ComputeSource:
    """Point-estimate convenience constructor."""
    ex = Interval.exact
    return ComputeSource(name, ex(k0), ex(pi_e), ex(tau_e), ex(pi_b), ex(tau_b))


def headroom_oom(allowance: float, capacity: float) -> float:
    """Orders of magnitude of erosion before ``capacity`` alone exhausts ``allowance``."""
    return math.inf if capacity <= 0 else math.log10(allowance / capacity)


def durability_years(headroom: float, annual_gain: float) -> float:
    return headroom / math.log10(annual_gain)


@dataclass
class StateLedger:
    state: str
    sources: list[ComputeSource] = field(default_factory=list)

    def l_e(self) -> Interval:
        total = Interval.exact(0.0)
        for s in self.sources:
            total = total + s.k_e
        return total

    def l_b(self) -> Interval:
        total = Interval.exact(0.0)
        for s in self.sources:
            total = total + s.k_b
        return total

    def certify(
        self, f_e: float, f_b: float, alpha_e: float = ALPHA, alpha_b: float = ALPHA
    ) -> dict[str, bool]:
        """Certification uses the conservative (high) end of every interval."""
        return {"evasion": self.l_e().high <= alpha_e * f_e, "breakout": self.l_b().high <= alpha_b * f_b}

    def binding_sources(self, f_e: float, f_b: float, alpha: float = ALPHA) -> list[tuple[str, str, float]]:
        """(source, ledger, headroom OOM) sorted by least headroom — the binding constraints on durability."""
        rows = [(s.name, "E", headroom_oom(alpha * f_e, s.k_e.high)) for s in self.sources]
        rows += [(s.name, "B", headroom_oom(alpha * f_b, s.k_b.high)) for s in self.sources]
        return sorted(rows, key=lambda r: r[2])


# --- census ------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class HoldingType:
    name: str
    stock: float  # Q(h, s), H100e
    missing_fraction: float  # mu(h)
    failed_missing: float  # D(h, s)


def census_missing(holdings: list[HoldingType]) -> float:
    """K_M(s) = sum_h mu(h) Q(h, s) + D(h, s)."""
    return sum(h.missing_fraction * h.stock + h.failed_missing for h in holdings)


def dark_compute_high_cooperation(k_m: float) -> float:
    """HC: stash <= 20 % on top of the missing amount, pi_E = 0.5 -> K_E <= 0.6 K_M."""
    return 0.5 * 1.2 * k_m


# --- inference-only fleets ---------------------------------------------------------------------------


def inference_only_breakout(fleet_h100e: float, phi: float) -> float:
    """Breakout contribution of seized inference-only hardware (pi_B = tau_B = 1)."""
    return phi * fleet_h100e


def inference_capacity_for_budget(budget_h100e: float, phi: float) -> float:
    """Inference demand (H100e) servable while staying within ``budget`` of the breakout allowance."""
    return budget_h100e / phi


# --- recomputation accounting -------------------------------------------------------------------------

MAX_RECOMPUTE_FACTOR = 1.5


@dataclass(frozen=True)
class RecomputeAccount:
    declared_model_flop: float  # e.g. 6 N D for a training run
    claimed_factor: float  # declared activation-recomputation overhead (>= 1)
    executed_flop: float  # from FlexHEG FLOP counters / HFU x peak x time
    tolerance: float = 0.05

    @property
    def allowed_factor(self) -> float:
        return min(max(self.claimed_factor, 1.0), MAX_RECOMPUTE_FACTOR)

    @property
    def unexplained_flop(self) -> float:
        return self.executed_flop - self.declared_model_flop * self.allowed_factor * (1.0 + self.tolerance)

    @property
    def flagged(self) -> bool:
        return self.unexplained_flop > 0.0 or self.claimed_factor > MAX_RECOMPUTE_FACTOR
