"""Authorization server: the issuer side of FLI Annex C (C.1 State / C.2 Agency / MIRI26 XV-notes quorum).

It signs ``ACL1`` cycle leases only when every precondition holds, and ``SUS1`` suspension orders:

1. **Eligibility** (``hwgov.treaty.compliance``): valid six-month certificate of compliance, no active
   Art. 6 / 7.11 / 8 / 16 suspension, >= 5 % AI-gains tax attestation — for every lease.
2. **Registered chip**: the target chip is in the Article V registry, active, at a declared facility, and
   registered to the requesting provider. The lease names the chip's *registered* FlexHEG device ID — the
   requester only names a serial, so it cannot steer a lease to an unregistered chip (Gate 3 finding 4).
3. **Training runs** (MIRI26 IV.2/IV.5): if the lease will serve a declared run above the Monitored Threshold,
   the run must pass ``evaluate_run`` (prior report, code and data, written on-site U.S. and PRC inspector
   approvals, Whitelist verification) — runs above the Strict Thresholds are never authorized.
4. **Lease length and rate**: at most ``lease_renewal_seconds x chip_clock_hz`` cycles per lease, at most one
   lease per chip per ``lease_renewal_seconds`` (the earliest moment the previous lease could have run out),
   and every lease expires ``lease_validity_seconds`` after issue (ACL1 ``not_after``, checked by the chip's
   guarantee processor). Leases therefore cannot be stockpiled to outlast a non-renewal (finding 3), and a
   chip's authorized cycles never exceed what it can physically run in wall-clock time.
5. **VCAD pacing** (unless the server runs a pure Annex C regime): a *capabilities-capable* lease (mode 1, or
   mode 2 with a non-zero capabilities quota) needs a current, validated disclosure, and a provider's
   capabilities cycles across its whole fleet never exceed ``cap x`` its authorized cycles — exact integer
   arithmetic, so many small leases cannot overdraw the pool by rounding. Because of the per-chip rate (4)
   the denominator is bounded by the fleet's wall-clock capacity: issuing unused inference leases cannot
   inflate it faster than real time (finding 5), so capabilities cycles stay below ``cap x`` the fleet's
   compute time, idle time included (PAI Supplement C counts idle compute in the total). Leases that can only
   run verified non-capabilities classes (external inference, safeguards) are still granted.
6. **Deployment lag** (Supplement D): the authority — not the requester — chooses the checkpoint a lag lease
   clears (newest auditor-registered checkpoint older than the lag); the chip enforces it per class.
7. **Fresh authorization IDs**: strictly increasing, never reused (the chips' anti-replay store rejects any
   reuse anyway).
8. **Suspension orders** carry ``min_authorization_id`` = the next unissued ID: every lease issued before the
   order is void on the chip from then on, persistently, so no stockpiled lease can lift it (finding 3).
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from fractions import Fraction

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.annexc.lease import (
    CTX_LEASE,
    CTX_SUSPEND,
    Lease,
    LeaseError,
    SuspensionOrder,
    is_capabilities_class,
    sign_quorum,
)
from hwgov.annexc.schema import EnforcementMode, KeyProfile, LagPolicy, SuspensionArticle
from hwgov.perimeter.deployment_lag import CheckpointRegistry
from hwgov.treaty.compliance import (
    EligibilityPolicy,
    ProviderStanding,
    RiskFinding,
    SuspensionRegister,
    evaluate_eligibility,
)
from hwgov.treaty.flop_tiers import InspectorApproval, RunDeclaration, evaluate_run
from hwgov.treaty.registry import ChipRegistry, ChipStatus
from hwgov.treaty.whitelist import WhitelistReport
from hwgov.vcad.params import PolicyParams, load_params

SECONDS_PER_DAY = 86_400


@dataclass(frozen=True)
class LeaseRequest:
    provider: str
    chip_serial: str
    mode: EnforcementMode
    cycles: int
    workload_mask: int = 0xFF
    lag_policy: LagPolicy = LagPolicy.NONE
    requested_cap_cycles: int = 0
    run: RunDeclaration | None = None
    approvals: tuple[InspectorApproval, ...] = ()
    whitelist: WhitelistReport | None = None


@dataclass(frozen=True)
class Grant:
    lease: Lease
    message: bytes  # ACL1 body || signature list


@dataclass(frozen=True)
class Refusal:
    reasons: tuple[str, ...]


@dataclass
class CapabilitiesPool:
    """Per-provider pooled quota: cap_granted <= floor(cap * total_granted) at every grant."""

    cap: Fraction
    total_granted: int = 0
    cap_granted: int = 0

    def headroom(self, cycles: int) -> int:
        allowed = math.floor(self.cap * (self.total_granted + cycles))
        return max(0, allowed - self.cap_granted)

    def commit(self, cycles: int, cap_cycles: int) -> None:
        if cap_cycles > self.headroom(cycles):
            raise LeaseError("capabilities pool overdrawn")
        self.total_granted += cycles
        self.cap_granted += cap_cycles


@dataclass
class AuthorizationServer:
    profile: KeyProfile
    keys: Sequence[Ed25519PrivateKey]
    signers: Sequence[int]
    registry: ChipRegistry
    eligibility: EligibilityPolicy
    suspensions: SuspensionRegister = field(default_factory=SuspensionRegister)
    params: PolicyParams = field(default_factory=load_params)
    ruleset_version: int = 1
    min_fw_version: int = 1
    next_authorization_id: int = 1
    next_order_id: int = 1
    pools: dict[str, CapabilitiesPool] = field(default_factory=dict)
    chip_owner: dict[str, str] = field(default_factory=dict)
    checkpoints: CheckpointRegistry | None = None
    vcad_pacing: bool = True  # False: a pure Annex C regime (no capabilities pool, no disclosure gate)
    last_issued_s: dict[str, int] = field(default_factory=dict)  # chip serial -> issue time of its last lease

    def max_cycles(self) -> int:
        return self.renewal_seconds() * self.params["chip_clock_hz"].integer()

    def renewal_seconds(self) -> int:
        return self.params["lease_renewal_seconds"].integer()

    def _pool(self, provider: str) -> CapabilitiesPool:
        return self.pools.setdefault(
            provider, CapabilitiesPool(self.params["capabilities_cap_fraction"].fraction())
        )

    def _chip(self, req: LeaseRequest, now_s: int) -> tuple[bytes, list[str]]:
        """The registered device ID the lease will name, or the reasons the chip cannot get a lease now."""
        chip = self.registry.chips.get(req.chip_serial)
        if chip is None:
            return b"", ["Art. V: chip not in the registry"]
        if chip.status != ChipStatus.ACTIVE or chip.facility not in self.registry.declared_facilities:
            return b"", ["Art. V: chip not active at a declared facility"]
        if self.chip_owner.get(req.chip_serial) != req.provider:
            return b"", ["chip is not registered to this provider"]
        if chip.device_id is None:
            return b"", ["Art. V: chip has no registered FlexHEG device ID"]
        last = self.last_issued_s.get(req.chip_serial)
        if last is not None and now_s < last + self.renewal_seconds():
            interval = self.renewal_seconds()
            reason = f"Annex C: one lease per chip per {interval} s renewal interval"
            return b"", [f"{reason} (next at {last + interval})"]
        return chip.device_id, []

    def _quota(self, req: LeaseRequest) -> tuple[int, list[str]]:
        """Capabilities cycles the lease can spend and any pool violation. A mode-1 lease is canonical (every
        class may run), so under VCAD pacing all of its cycles count as capabilities cycles."""
        if req.mode == EnforcementMode.ANNEX_C_CYCLE_LEASE:
            cap_cycles = req.cycles
        elif req.mode == EnforcementMode.VCAD_QUOTA_GATED:
            cap_classes = any(is_capabilities_class(c) for c in range(8) if (req.workload_mask >> c) & 1)
            cap_cycles = min(req.requested_cap_cycles, req.cycles) if cap_classes else 0
        else:
            return 0, ["leases are mode 1 (Annex C) or mode 2 (VCAD quota-gated)"]
        if self.vcad_pacing and cap_cycles > self._pool(req.provider).headroom(req.cycles):
            return cap_cycles, ["VCAD: capabilities quota exceeds the provider's pooled cap"]
        return cap_cycles, []

    def _cleared_checkpoint(self, req: LeaseRequest, day: int) -> tuple[bytes, list[str]]:
        """The authority, not the requester, picks the checkpoint a deployment-lag lease clears: the newest
        auditor-registered checkpoint at least ``deployment_lag_days`` old (none: all-zero digest, so internal
        classes match no model at all — fail-closed)."""
        if req.lag_policy == LagPolicy.NONE:
            return bytes(32), []
        if self.checkpoints is None:
            return bytes(32), ["no checkpoint registry configured for a deployment-lag policy"]
        lag_seconds = self.params["deployment_lag_days"].integer() * SECONDS_PER_DAY
        cleared = self.checkpoints.cleared_checkpoint(day * SECONDS_PER_DAY, lag_seconds)
        return (bytes(32) if cleared is None else cleared), []

    def request(
        self,
        req: LeaseRequest,
        standing: ProviderStanding,
        day: int,
        tax_year: int,
        *,
        now_s: int | None = None,
    ) -> Grant | Refusal:
        """Evaluate a lease request on ``day``; ``now_s`` is the issuing clock in seconds (the same clock the
        chips' guarantee processors use for ``not_after``; default: the start of ``day``)."""
        now = day * SECONDS_PER_DAY if now_s is None else now_s
        eligibility = evaluate_eligibility(standing, day, tax_year, self.suspensions, self.eligibility)
        reasons = list(eligibility.reasons)
        if standing.provider != req.provider:
            reasons.append("standing belongs to a different provider")
        device_id, chip_reasons = self._chip(req, now)
        reasons += chip_reasons
        if req.run is not None:
            whitelist_ok = req.whitelist is not None and req.whitelist.passed
            decision = evaluate_run(req.run, req.approvals, whitelist_passed=whitelist_ok)
            if not decision.allowed:
                reasons += decision.reasons
        if not 1 <= req.cycles <= self.max_cycles():
            reasons.append(f"lease length must be 1..{self.max_cycles()} cycles")
        cap_cycles, quota_reasons = self._quota(req)
        reasons += quota_reasons
        if self.vcad_pacing and cap_cycles > 0 and not eligibility.vcad_current:
            reasons += (
                eligibility.vcad_reasons
            )  # capabilities work needs a current disclosure; inference does not
        cleared, lag_reasons = self._cleared_checkpoint(req, day)
        reasons += lag_reasons
        if reasons:
            return Refusal(tuple(reasons))
        not_after = now + self.params["lease_validity_seconds"].integer()
        if req.mode == EnforcementMode.ANNEX_C_CYCLE_LEASE:
            lease = Lease.annex_c(
                device_id,
                self.next_authorization_id,
                req.cycles,
                self.profile,
                not_after=not_after,
                ruleset_version=self.ruleset_version,
                min_fw_version=self.min_fw_version,
            )
        else:
            lease = Lease(
                device_id,
                self.next_authorization_id,
                self.profile,
                req.mode,
                req.workload_mask,
                req.lag_policy,
                req.cycles,
                cap_cycles,
                cleared,
                self.ruleset_version,
                self.min_fw_version,
                not_after,
            )
        body = lease.body()  # validates every ACL1 constraint before anything is committed
        if self.vcad_pacing:
            self._pool(req.provider).commit(req.cycles, cap_cycles)
        self.next_authorization_id += 1
        self.last_issued_s[req.chip_serial] = now
        return Grant(lease, sign_quorum(body, CTX_LEASE, self.keys, self.signers))

    def suspend(
        self,
        provider: str,
        chip_ids: Sequence[bytes],
        *,
        article: SuspensionArticle,
        day: int,
        issued_at: int,
        reason: str,
        reason_digest: bytes,
    ) -> list[bytes]:
        """Record the suspension and sign one SUS1 order per chip (chips stall at the next cycle edge). Each
        order voids every lease issued so far (``min_authorization_id`` = the next unissued ID)."""
        self.suspensions.suspend(provider, article, day, reason)
        orders = []
        for chip_id in chip_ids:
            order = SuspensionOrder(
                chip_id, self.next_order_id, article, issued_at, reason_digest, self.next_authorization_id
            )
            self.next_order_id += 1
            orders.append(sign_quorum(order.body(), CTX_SUSPEND, self.keys, self.signers))
        return orders

    def act_on_finding(self, finding: RiskFinding, chip_ids: Sequence[bytes], issued_at: int) -> list[bytes]:
        """FLI Art. 3/6/8: a verified Annex A finding suspends the provider (Art. 6, reversible per Art. 6.3);
        an emergency acts before investigation (Art. 8); an open, unverified case changes nothing yet. The
        flag is administrative: only its label and the case reference enter the order (as a digest)."""
        article = finding.article()
        if article is None:
            return []
        reason = f"Annex A {finding.flag.value}: case {finding.case_reference}"
        digest = hashlib.sha256(reason.encode()).digest()
        return self.suspend(
            finding.provider,
            chip_ids,
            article=article,
            day=finding.day,
            issued_at=issued_at,
            reason=reason,
            reason_digest=digest,
        )
