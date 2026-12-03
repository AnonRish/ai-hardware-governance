"""Bit-exact, cycle-level Python twin of ``rtl/flexheg/guaranteeable_mem_ctrl.sv`` (ARCHITECTURE.md §16.2).

Semantics as in :mod:`hwgov.annexc.gate_model`: :meth:`GuaranteeableMemModel.outputs` is the cycle's
combinational view of the current registers and inputs, :meth:`GuaranteeableMemModel.step` returns it and then
applies the rising edge with the RTL's nonblocking priorities (scrub engine, ownership changes, then tamper,
which overrides). The memory array is never reset; a controller reset drops every owner and schedules every
region for zeroization.
"""

from __future__ import annotations

from dataclasses import dataclass, field

OP_ASSIGN = 1
OP_RELEASE = 2


@dataclass(frozen=True)
class GmInputs:
    rst_n: bool = True
    clk_en: bool = True
    tamper_fused: bool = False
    ctl_valid: bool = False
    ctl_op: int = 0
    ctl_region: int = 0
    ctl_owner: int = 0
    req_valid: bool = False
    req_we: bool = False
    req_region: int = 0
    req_addr: int = 0
    req_wdata: int = 0
    req_owner: int = 0
    req_auth: bool = False


@dataclass(frozen=True)
class GmOutputs:
    ctl_ack: bool
    ctl_nack: bool
    req_grant: bool
    rsp_valid: bool
    rsp_rdata: int
    owned: int
    dirty: int
    scrub_pending: int
    attest_clean: int
    erase_count: tuple[int, ...]
    scrub_busy: bool


@dataclass
class GuaranteeableMemModel:
    nreg: int = 4
    words: int = 16
    dw: int = 32
    mem: list[int] = field(default_factory=list)
    own: list[bool] = field(init=False)
    dirty: list[bool] = field(init=False)
    scrub: list[bool] = field(init=False)
    owner: list[int] = field(init=False)
    ecount: list[int] = field(init=False)
    sact: bool = field(init=False, default=False)
    sreg: int = field(init=False, default=0)
    ptr: int = field(init=False, default=0)
    rvalid: bool = field(init=False, default=False)
    rdata: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        if self.nreg < 2 or self.nreg & (self.nreg - 1) or self.words < 2 or self.words & (self.words - 1):
            raise ValueError("NREG and WORDS are powers of two >= 2")
        if not self.mem:
            self.mem = [0] * (self.nreg * self.words)
        if len(self.mem) != self.nreg * self.words:
            raise ValueError("memory image has the wrong size")
        self.reset()

    def reset(self) -> None:
        """Controller reset: the array keeps its contents."""
        n = self.nreg
        self.own, self.dirty, self.scrub = [False] * n, [True] * n, [True] * n
        self.owner, self.ecount = [0] * n, [0] * n
        self.sact, self.sreg, self.ptr, self.rvalid, self.rdata = False, 0, 0, False, 0

    def _mask(self, value: int) -> int:
        return value & ((1 << self.dw) - 1)

    def _bits(self, flags: list[bool]) -> int:
        return sum(int(f) << r for r, f in enumerate(flags))

    def _decisions(self, i: GmInputs) -> tuple[bool, bool, bool]:
        cr, rr = i.ctl_region % self.nreg, i.req_region % self.nreg
        assign_ok = (
            i.clk_en
            and i.ctl_valid
            and i.ctl_op == OP_ASSIGN
            and not i.tamper_fused
            and not self.own[cr]
            and not self.dirty[cr]
            and not self.scrub[cr]
            and i.ctl_owner != 0
        )
        release_ok = (
            i.clk_en and i.ctl_valid and i.ctl_op == OP_RELEASE and not i.tamper_fused and self.own[cr]
        )
        grant = (
            i.clk_en
            and i.req_valid
            and i.req_auth
            and not i.tamper_fused
            and not self.sact
            and self.own[rr]
            and not self.scrub[rr]
            and self.owner[rr] == i.req_owner
        )
        return assign_ok, release_ok, grant

    def outputs(self, i: GmInputs) -> GmOutputs:
        assign_ok, release_ok, grant = self._decisions(i)
        ack = assign_ok or release_ok
        rsp_valid = self.rvalid and not i.tamper_fused
        clean = [not (o or d or s) for o, d, s in zip(self.own, self.dirty, self.scrub, strict=True)]
        return GmOutputs(
            ctl_ack=ack,
            ctl_nack=i.ctl_valid and not ack,
            req_grant=grant,
            rsp_valid=rsp_valid,
            rsp_rdata=self.rdata if rsp_valid else 0,
            owned=self._bits(self.own),
            dirty=self._bits(self.dirty),
            scrub_pending=self._bits(self.scrub),
            attest_clean=self._bits(clean),
            erase_count=tuple(self.ecount),
            scrub_busy=self.sact,
        )

    def step(self, i: GmInputs) -> GmOutputs:  # noqa: PLR0912 - mirrors the RTL's prioritised always_ff branches
        out = self.outputs(i)
        if not i.rst_n:
            self.reset()
            return out
        if not i.clk_en:
            return out
        assign_ok, release_ok, grant = self._decisions(i)
        cr, rr = i.ctl_region % self.nreg, i.req_region % self.nreg
        req_idx = rr * self.words + (i.req_addr % self.words)
        own0, dirty0 = list(self.own), list(self.dirty)  # pre-edge values (nonblocking semantics)
        sweep_done = self.sact and self.ptr == self.words - 1
        sreg0 = self.sreg
        # read response: the array as it was before this edge (nonblocking read)
        read = grant and not i.req_we
        self.rvalid, self.rdata = read, (self.mem[req_idx] if read else 0)
        # memory write port (scrub priority)
        if self.sact:
            self.mem[self.sreg * self.words + self.ptr] = 0
        elif grant and i.req_we:
            self.mem[req_idx] = self._mask(i.req_wdata)
        if grant and i.req_we:
            self.dirty[rr] = True
        # scrub engine
        if self.sact:
            if sweep_done:
                self.sact, self.ptr = False, 0
                self.scrub[sreg0] = False
                self.dirty[sreg0] = False
                self.ecount[sreg0] = (self.ecount[sreg0] + 1) & 0xFFFF_FFFF
            else:
                self.ptr += 1
        else:
            pending = [r for r in range(self.nreg) if self.scrub[r]]
            if pending:
                self.sact, self.sreg, self.ptr = True, pending[0], 0
        # ownership changes
        if assign_ok:
            self.own[cr], self.owner[cr] = True, i.ctl_owner
        if release_ok:
            self.own[cr], self.owner[cr] = False, 0
            self.scrub[cr] = self.dirty[cr] = True
        # tamper overrides (pre-edge own / dirty)
        if i.tamper_fused:
            self.own = [False] * self.nreg
            self.owner = [0] * self.nreg
            self.rvalid, self.rdata = False, 0
            for r in range(self.nreg):
                if (own0[r] or dirty0[r]) and not (sweep_done and sreg0 == r):
                    self.scrub[r] = self.dirty[r] = True
        return out

    def region_words(self, region: int) -> list[int]:
        base = region * self.words
        return self.mem[base : base + self.words]
