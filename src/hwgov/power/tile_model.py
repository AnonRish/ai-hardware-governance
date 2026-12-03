"""Bit-exact Python twin of ``rtl/compute/act_tile.sv`` (ARCHITECTURE.md §18).

``outputs(i)`` returns what the tile drives combinationally in a cycle with inputs ``i``; ``step(i)`` applies
that cycle's rising edge. The RTL co-simulation compares every output in every cycle
(tests/ext_f_power/test_act_rtl.py).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum

U64 = (1 << 64) - 1


class Op(IntEnum):
    NOP = 0
    LDW = 1
    MAC = 2
    MACI = 3
    ST = 4
    UPD = 5
    SEND = 6
    RECV = 7


READS = (Op.LDW, Op.MAC, Op.UPD)
WRITES = (Op.ST, Op.UPD, Op.RECV)
FLITS = (Op.SEND, Op.RECV)
MACS = (Op.MAC, Op.MACI)
COUNTERS = (
    "total_cycles",
    "active_cycles",
    "whole_chip_idle_cycles",
    "sram_reads",
    "sram_writes",
    "interconnect_flits",
    "mac_ops",
    "stall_cycles",
)


@dataclass(frozen=True)
class TileInputs:
    rst_n: bool = True
    exec_en: bool = True
    op_valid: bool = False
    op_code: int = 0
    op_addr: int = 0
    op_data: int = 0
    fo_ready: bool = False
    fi_valid: bool = False
    fi_data: int = 0


@dataclass(frozen=True)
class TileOutputs:
    op_ready: bool
    fo_valid: bool
    fo_data: int
    fi_ready: bool
    clk_gate_en: bool
    counters: tuple[int, ...]  # in COUNTERS order


def _signed(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


@dataclass
class TileModel:
    lanes: int = 4
    dw: int = 8
    aw: int = 5
    min_idle_window: int = 8
    mem: list[int] = field(default_factory=list)
    w: int = 0
    acc: list[int] = field(default_factory=list)
    counters: list[int] = field(default_factory=lambda: [0] * len(COUNTERS))
    idle_run: int = 0

    def __post_init__(self) -> None:
        if not self.mem:
            self.mem = [0] * (1 << self.aw)
        if not self.acc:
            self.acc = [0] * self.lanes

    @property
    def accw(self) -> int:
        return 2 * self.dw + 4

    def reset(self) -> None:
        """Logic reset: registers and counters clear, the SRAM keeps its contents."""
        self.w = 0
        self.acc = [0] * self.lanes
        self.counters = [0] * len(COUNTERS)
        self.idle_run = 0

    def _lane(self, word: int, i: int) -> int:
        return (word >> (self.dw * i)) & ((1 << self.dw) - 1)

    def _top_acc(self) -> int:
        out = 0
        for i, a in enumerate(self.acc):
            out |= (a >> (self.accw - self.dw)) << (self.dw * i)
        return out

    def _decode(self, i: TileInputs) -> tuple[bool, bool, bool, bool]:
        go = i.op_valid and i.exec_en
        can = i.fo_ready if i.op_code == Op.SEND else (i.fi_valid if i.op_code == Op.RECV else True)
        exec_ = go and can and i.op_code != Op.NOP
        stall = go and not can
        return go, can, exec_, stall

    def _idle_inc(self, i: TileInputs) -> bool:
        frozen = self.counters[0] == U64
        return not frozen and not i.op_valid and self.idle_run >= self.min_idle_window - 1

    def outputs(self, i: TileInputs) -> TileOutputs:
        if not i.rst_n:
            counters = (0,) * len(COUNTERS)
            # registers read their reset values while reset is asserted
            saved = (self.w, list(self.acc), list(self.counters), self.idle_run)
            self.reset()
            out = self.outputs(TileInputs(**{**i.__dict__, "rst_n": True}))
            self.w, self.acc, self.counters, self.idle_run = saved[0], saved[1], saved[2], saved[3]
            return TileOutputs(
                out.op_ready, out.fo_valid, out.fo_data, out.fi_ready, out.clk_gate_en, counters
            )
        go, can, _exec, _stall = self._decode(i)
        return TileOutputs(
            op_ready=go and can,
            fo_valid=go and i.op_code == Op.SEND,
            fo_data=self._top_acc(),
            fi_ready=go and i.op_code == Op.RECV,
            clk_gate_en=not self._idle_inc(i),
            counters=tuple(self.counters),
        )

    def step(self, i: TileInputs) -> None:  # noqa: PLR0912 - mirrors the RTL's edge, register by register
        if not i.rst_n:
            _go, _can, exec_, _stall = self._decode(i)
            self.reset()
            if exec_ and i.op_code in WRITES:  # the SRAM write port has no reset term
                self._write(i, top_acc=0, rd=self.mem[i.op_addr])
            return
        _go, _can, exec_, stall = self._decode(i)
        idle_inc = self._idle_inc(i)
        rd = self.mem[i.op_addr]
        top_acc = self._top_acc()
        # counters
        c = self.counters
        if c[0] != U64:
            c[0] += 1
            if exec_:
                c[1] += 1
                if i.op_code in READS:
                    c[3] += 1
                if i.op_code in WRITES:
                    c[4] += 1
                if i.op_code in FLITS:
                    c[5] += 1
                if i.op_code in MACS:
                    c[6] = U64 if c[6] > U64 - self.lanes else c[6] + self.lanes
            if idle_inc:
                c[2] += 1
            if stall:
                c[7] += 1
        if not i.op_valid:
            self.idle_run = min(self.idle_run + 1, self.min_idle_window - 1)
        else:
            self.idle_run = 0
        if not exec_:
            return
        if i.op_code in WRITES:
            self._write(i, top_acc, rd)
        if i.op_code == Op.LDW:
            self.w = rd
        elif i.op_code in MACS:
            src = i.op_data if i.op_code == Op.MACI else rd
            mask = (1 << self.accw) - 1
            for lane in range(self.lanes):
                prod = _signed(self._lane(self.w, lane), self.dw) * _signed(self._lane(src, lane), self.dw)
                self.acc[lane] = (self.acc[lane] + prod) & mask
        elif i.op_code in (Op.ST, Op.UPD, Op.SEND):
            self.acc = [0] * self.lanes

    def _write(self, i: TileInputs, top_acc: int, rd: int) -> None:
        if i.op_code == Op.ST:
            self.mem[i.op_addr] = top_acc
        elif i.op_code == Op.UPD:
            word = 0
            mask = (1 << self.dw) - 1
            for lane in range(self.lanes):
                upd = (self._lane(rd, lane) - (self.acc[lane] >> (self.accw - self.dw))) & mask
                word |= upd << (self.dw * lane)
            self.mem[i.op_addr] = word
        else:
            self.mem[i.op_addr] = i.fi_data & ((1 << (self.dw * self.lanes)) - 1)
