"""Bit-exact, cycle-level Python twins of ``cycle_lease_core`` and ``vcad_hw_telemetry``'s meters.

Used for randomized lockstep co-simulation against the CXXRTL models and to generate golden per-cycle traces.
Semantics (ARCHITECTURE.md §9.5-§9.6): :meth:`CycleLeaseCoreModel.step` first computes the cycle's
combinational outputs from the current registers and inputs, then applies the rising edge, exactly like the
RTL. The tamper fuse is modelled as in the formal environment: set by the burn output, never cleared, sensed
back at boot. The tamper latch (= burn request) is in the always-on domain: only ``aon_rst_n`` clears it, and
it latches a tamper in any cycle, including one with the functional reset asserted (Gate 3 audit finding 8).
The gate leaves KEYLOAD only after the persisted floors were written (finding 2).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum

from hwgov.annexc.lease import (
    CANONICAL_MODE1_MASK,
    Lease,
    ReplayWindow,
    is_capabilities_class,
    is_internal_class,
)
from hwgov.annexc.schema import EnforcementMode, LagPolicy, WorkloadClass

U64 = (1 << 64) - 1


class GateState(IntEnum):
    BOOT = 0
    KEYLOAD = 1
    STALLED = 2
    AUTH = 3
    FUSED = 4


class Reject(IntEnum):
    NONE = 0
    FORMAT = 1
    TAG = 2
    CHIP = 3
    PROFILE = 4
    MODE = 5
    CANONICAL = 6
    CYCLES = 7
    RULESET = 8
    FIRMWARE = 9
    REPLAY = 10
    STATE = 11


@dataclass(frozen=True)
class ParsedLease:
    """What ``acg1_receiver`` presents to the core with ``rx_valid``."""

    format_ok: bool
    tag_ok: bool
    chip_id: bytes
    auth_id: int
    profile: int
    mode: int
    mask: int
    lag: int
    cycles: int
    quota: int
    ckpt: bytes
    ruleset: int
    min_fw: int

    @classmethod
    def from_lease(cls, lease: Lease, *, tag_ok: bool = True, format_ok: bool = True) -> ParsedLease:
        return cls(
            format_ok,
            tag_ok,
            lease.target_chip_id,
            lease.authorization_id,
            int(lease.key_profile),
            int(lease.mode),
            lease.workload_mask,
            int(lease.lag_policy),
            lease.allowed_cycles,
            lease.cap_quota_cycles,
            lease.cleared_ckpt_digest,
            lease.ruleset_version,
            lease.min_fw_version,
        )


@dataclass(frozen=True)
class CoreInputs:
    rst_n: bool = True
    aon_rst_n: bool = True
    tamper_trip: bool = False
    suspend_req: bool = False
    wl_valid: bool = False
    wl_class: int = 0
    wl_ckpt: bytes = bytes(32)
    rx: ParsedLease | None = None
    key_nonzero: bool = True
    key_lock: bool = False
    floor_we: bool = False
    floor_id: int = 0
    floor_ruleset: int = 0
    fw_version: int = 1


@dataclass(frozen=True)
class CoreOutputs:
    compute_en: bool
    class_en: int
    exec_en: bool
    cap_compute_en: bool
    lease_accept: bool
    lease_reject: bool
    reason: Reject
    tamper_fused: bool
    state: GateState
    remaining: int
    quota: int


@dataclass
class CycleLeaseCoreModel:
    chip_id: bytes
    profile_cfg: int
    mode_cfg: int
    replay_width: int = 64
    state: GateState = GateState.BOOT
    tamper_q: bool = False  # always-on domain; also the fuse-burn request
    floor_loaded: bool = False
    suspended: bool = False
    rem: int = 0
    quota: int = 0
    auth: int = 0
    mask: int = 0
    lag: int = 0
    ckpt: bytes = bytes(32)
    ruleset: int = 0
    reason_q: Reject = Reject.NONE
    fuse: bool = False  # the physical fuse (survives resets)
    window: ReplayWindow = field(init=False)

    def __post_init__(self) -> None:
        self.window = ReplayWindow(self.replay_width)

    # ---- combinational ---------------------------------------------------------------------------------
    def _reason(self, rx: ParsedLease, fw_version: int) -> Reject:
        mode_ok = rx.mode == self.mode_cfg and self.mode_cfg in (
            EnforcementMode.ANNEX_C_CYCLE_LEASE,
            EnforcementMode.VCAD_QUOTA_GATED,
        )
        canonical = rx.lag <= LagPolicy.INTERNAL_LAG_SAFETY_CARVEOUT and (
            rx.mode != EnforcementMode.ANNEX_C_CYCLE_LEASE
            or (rx.mask == CANONICAL_MODE1_MASK and rx.quota == rx.cycles and rx.lag == LagPolicy.NONE)
        )
        checks = (
            (rx.format_ok, Reject.FORMAT),
            (rx.tag_ok, Reject.TAG),
            (rx.chip_id == self.chip_id, Reject.CHIP),
            (rx.profile == self.profile_cfg, Reject.PROFILE),
            (mode_ok, Reject.MODE),
            (canonical, Reject.CANONICAL),
            (rx.cycles != 0 and rx.quota <= rx.cycles, Reject.CYCLES),
            (rx.ruleset >= self.ruleset, Reject.RULESET),
            (rx.min_fw <= fw_version, Reject.FIRMWARE),
            (self.window.fresh(rx.auth_id), Reject.REPLAY),
            (self.state in (GateState.STALLED, GateState.AUTH), Reject.STATE),
        )
        for ok, reason in checks:
            if not ok:
                return reason
        return Reject.NONE

    def _ckpt_ok(self, workload_class: int, match: bool) -> bool:
        if self.lag == LagPolicy.NONE:
            return True
        if self.lag == LagPolicy.INTERNAL_LAG:
            return not is_internal_class(workload_class) or match
        if self.lag == LagPolicy.UNIFORM_LAG:
            return match
        if self.lag == LagPolicy.INTERNAL_LAG_SAFETY_CARVEOUT:
            return (
                not is_internal_class(workload_class)
                or workload_class == WorkloadClass.NON_CAP_SAFETY_RND
                or match
            )
        return False

    def outputs(self, inp: CoreInputs) -> CoreOutputs:
        tamper_fused = self.tamper_q or self.fuse
        compute_en = self.state == GateState.AUTH and not inp.tamper_trip and not tamper_fused
        match = inp.wl_ckpt == self.ckpt
        class_en = 0
        for c in range(8):
            enabled = (
                compute_en
                and bool((self.mask >> c) & 1)
                and (not is_capabilities_class(c) or self.quota != 0)
                and self._ckpt_ok(c, match)
            )
            class_en |= int(enabled) << c
        exec_en = inp.wl_valid and bool((class_en >> inp.wl_class) & 1)
        event_ok = not inp.tamper_trip and not inp.suspend_req
        reason = self._reason(inp.rx, inp.fw_version) if inp.rx is not None else Reject.NONE
        accept = inp.rx is not None and event_ok and reason == Reject.NONE
        reject = inp.rx is not None and event_ok and reason != Reject.NONE
        return CoreOutputs(
            compute_en=compute_en,
            class_en=class_en,
            exec_en=exec_en,
            cap_compute_en=bool((class_en >> WorkloadClass.CAPABILITIES_RND) & 1),
            lease_accept=accept,
            lease_reject=reject,
            reason=reason,
            tamper_fused=tamper_fused,
            state=self.state,
            remaining=self.rem,
            quota=self.quota,
        )

    # ---- clock edge ------------------------------------------------------------------------------------
    def step(self, inp: CoreInputs) -> CoreOutputs:
        out = self.outputs(inp)
        tamper_before = self.tamper_q  # the burn output during this cycle
        fused_now = out.tamper_fused
        # Always-on domain: cleared only by the battery-connection reset; a tamper latches in any cycle.
        if not inp.aon_rst_n:
            self.tamper_q = False
        elif inp.tamper_trip:
            self.tamper_q = True
        # Functional domain.
        if not inp.rst_n:
            self._reset()
        elif inp.tamper_trip or fused_now:
            self.state = GateState.FUSED
            self.rem = self.quota = self.mask = 0
        else:
            self._edge(inp, out)
        if tamper_before:
            self.fuse = True
        return out

    def _reset(self) -> None:
        """Functional reset: every lease register, but not the always-on tamper latch (or the fuse)."""
        self.state = GateState.BOOT
        self.suspended = self.floor_loaded = False
        self.rem = self.quota = self.auth = self.mask = self.lag = self.ruleset = 0
        self.ckpt = bytes(32)
        self.reason_q = Reject.NONE
        self.window = ReplayWindow(self.replay_width)

    def _edge(self, inp: CoreInputs, out: CoreOutputs) -> None:
        if out.lease_reject:
            self.reason_q = out.reason
        if self.state == GateState.BOOT:
            self.state = GateState.KEYLOAD
            return
        if self.state == GateState.KEYLOAD:
            loaded_before = self.floor_loaded
            if inp.floor_we:
                self.floor_loaded = True
                self.window.load_floor(inp.floor_id)
                self.ruleset = max(self.ruleset, inp.floor_ruleset)
            if inp.key_lock and inp.key_nonzero and loaded_before:
                self.state = GateState.STALLED
            return
        if self.state == GateState.FUSED:
            self.rem = self.quota = 0
            return
        # STALLED / AUTH
        if inp.suspend_req:
            self.state, self.suspended, self.rem, self.quota = GateState.STALLED, True, 0, 0
        elif out.lease_accept:
            rx = inp.rx
            assert rx is not None
            self.window.commit(rx.auth_id)
            self.state, self.suspended = GateState.AUTH, False
            self.rem, self.quota, self.auth = rx.cycles, rx.quota, rx.auth_id
            self.mask, self.lag, self.ckpt, self.ruleset = rx.mask, rx.lag, rx.ckpt, rx.ruleset
            self.reason_q = Reject.NONE
        elif out.compute_en:
            if out.exec_en and is_capabilities_class(inp.wl_class):
                self.quota -= 1
            if self.rem == 1:
                self.state = GateState.STALLED
            self.rem -= 1


# ---------------------------------------------------------------------------------------------------
# Telemetry meters
# ---------------------------------------------------------------------------------------------------


@dataclass
class VcadMeterModel:
    """Twin of the vcad_hw_telemetry meters (cumulative, saturating, frozen at total = 2^64 - 1)."""

    min_idle_window: int = 16
    total: int = 0
    stalled: int = 0
    idle: int = 0
    active: list[int] = field(default_factory=lambda: [0] * 8)
    idle_run: int = 0
    epoch: int = 0

    def step(
        self,
        *,
        compute_en: bool,
        exec_en: bool,
        wl_valid: bool,
        wl_class: int,
        core_busy: int,
        ckpt_change: bool = False,
    ) -> bool:
        """Advance one cycle; returns whether the cycle was credited as whole-chip idle."""
        busy_any = core_busy != 0
        chip_idle_now = not busy_any and not wl_valid
        frozen = self.total == U64
        run_cap = self.min_idle_window - 1
        idle_inc = not frozen and chip_idle_now and self.idle_run >= run_cap
        active_inc = not frozen and exec_en and busy_any
        if not frozen:
            self.total += 1
            if not compute_en:
                self.stalled += 1
            if idle_inc:
                self.idle += 1
            if active_inc:
                self.active[wl_class] += 1
        if chip_idle_now:
            self.idle_run = min(self.idle_run + 1, run_cap)
        else:
            self.idle_run = 0
        if ckpt_change and self.epoch != 0xFFFF_FFFF:
            self.epoch += 1
        return idle_inc
