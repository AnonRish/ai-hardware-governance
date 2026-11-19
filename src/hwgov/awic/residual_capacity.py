"""Residual training-capacity estimator for inference-only accelerators (HP §3.2.1, §4.1-4.2, §6.4.4).

Combines the structural audit result with explicit, user-tunable behavioural assumptions:

* **Token-interface GEMM laundering** (HP fn. 39): using the whitelisted model as a matmul oracle
  through tokens achieves at most ``(2/3) * sqrt(L/3) * r`` FLOP/s (L = context length, r = tokens/s
  in+out). Reproduces 12 GFLOP/s at L = 1e9, r = 1e6 (>80,000 such machines per H100e).
* **Exposed GEMM channels**: dynamic-matmul throughput reachable through non-token channels. Zero
  when the netlist audit passes R1 and R2; otherwise the caller supplies the exposed rate.
* **Backprop offloading** (MIRI p. 138): exporting activations/gradients to an external engine needs
  egress bandwidth; compared with the structural data-egress bound from audit rule R5.
* **Zeroth-order / forward-only approximation** (MIRI p. 138; HP fn. 13): ZO/evolutionary training
  needs forward passes at *generic, iteratively updated* weights. Impossible with hardwired weights or
  authenticated weights (any changed image fails the hash); otherwise the exposed rate is
  ``forward FLOP/s * zo_efficiency * reload duty cycle`` and is flagged.

Output: the residual training factor bound phi = residual training FLOP/s in H100e divided by the
licensed inference rating (HP §3.2.1), compared against a treaty cap (illustrative 1e-4, HP §6.4.4).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

H100E_FLOPS = 989e12  # dense 16-bit FLOP/s of one H100-equivalent (HP §3.2.1, fn. 14-15)
DEFAULT_PHI_CAP = 1e-4


def token_interface_gemm_bound(context_len: float, token_rate: float) -> float:
    """Maximal GEMM-laundering FLOP/s through the token interface: (2/3) * sqrt(L/3) * r (HP fn. 39)."""
    if context_len <= 0 or token_rate < 0:
        raise ValueError("context length must be positive and token rate non-negative")
    return (2.0 / 3.0) * math.sqrt(context_len / 3.0) * token_rate


@dataclass(frozen=True)
class AcceleratorProfile:
    """What a (certified) inference-only accelerator exposes to its operator."""

    name: str
    inference_h100e: float
    context_len: int
    token_rate: float
    forward_flops: float
    data_egress_bits_per_s: float
    weights_hardwired: bool = False
    weights_authenticated: bool = True
    weight_reload_s: float | None = None
    audit_r1_r2_pass: bool = True
    exposed_gemm_flops: float = 0.0
    embedded_cpu_flops: float = 0.0


@dataclass(frozen=True)
class OffloadDemand:
    """Bandwidth an adversary needs to offload backprop of a model trained on this hardware."""

    d_model: int
    n_layers: int
    bytes_per_activation: int = 2
    train_tokens_per_s: float = 1.0e5

    @property
    def required_bits_per_s(self) -> float:
        # Every layer's residual-stream activation for every token must leave the chip for an
        # external backward pass (and gradients would have to come back; counted once here).
        return 8.0 * self.bytes_per_activation * self.d_model * self.n_layers * self.train_tokens_per_s


@dataclass(frozen=True)
class ZerothOrderAssumptions:
    efficiency: float = 1e-3  # effective training FLOP per forward FLOP relative to backprop (conservative)


@dataclass
class ResidualReport:
    profile: str
    token_interface_flops: float
    exposed_gemm_flops: float
    zeroth_order_flops: float
    embedded_cpu_flops: float
    offload_feasible: bool
    offload_shortfall: float
    residual_flops: float
    phi: float
    phi_cap: float
    flags: list[str] = field(default_factory=list)

    @property
    def within_cap(self) -> bool:
        return self.phi <= self.phi_cap and not self.flags


def estimate(
    profile: AcceleratorProfile,
    offload: OffloadDemand,
    zo: ZerothOrderAssumptions | None = None,
    phi_cap: float = DEFAULT_PHI_CAP,
) -> ResidualReport:
    zo = zo or ZerothOrderAssumptions()
    flags: list[str] = []
    token_flops = token_interface_gemm_bound(profile.context_len, profile.token_rate)
    exposed = 0.0 if profile.audit_r1_r2_pass else profile.exposed_gemm_flops
    if not profile.audit_r1_r2_pass:
        flags.append("netlist audit failed R1/R2: exposed GEMM channel")
    if profile.weights_hardwired or profile.weights_authenticated:
        zo_flops = 0.0
    else:
        reload = profile.weight_reload_s if profile.weight_reload_s is not None else math.inf
        duty = 1.0 / (1.0 + reload) if math.isfinite(reload) else 0.0
        zo_flops = profile.forward_flops * zo.efficiency * duty
        if zo_flops > 0:
            flags.append("forward passes at generic weights possible: zeroth-order training exposure")
    required = offload.required_bits_per_s
    offload_feasible = profile.data_egress_bits_per_s >= required
    shortfall = required / profile.data_egress_bits_per_s if profile.data_egress_bits_per_s > 0 else math.inf
    if offload_feasible:
        flags.append("egress bandwidth sufficient to offload backpropagation")
    residual = token_flops + exposed + zo_flops + profile.embedded_cpu_flops
    phi = (residual / H100E_FLOPS) / profile.inference_h100e if profile.inference_h100e > 0 else math.inf
    if phi > phi_cap:
        flags.append(f"residual training factor {phi:.3g} exceeds cap {phi_cap:.3g}")
    return ResidualReport(
        profile=profile.name,
        token_interface_flops=token_flops,
        exposed_gemm_flops=exposed,
        zeroth_order_flops=zo_flops,
        embedded_cpu_flops=profile.embedded_cpu_flops,
        offload_feasible=offload_feasible,
        offload_shortfall=shortfall,
        residual_flops=residual,
        phi=phi,
        phi_cap=phi_cap,
        flags=flags,
    )
