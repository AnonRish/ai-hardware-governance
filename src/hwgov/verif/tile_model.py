"""Bit-exact Python twin of ``rtl/compute/verif_native_tile.sv`` (ARCHITECTURE.md §19).

The local memory is the Guaranteeable Memory twin (``hwgov.compose.gm_model``), the arithmetic the binary32
model (``hwgov.verif.fp32``). ``outputs(i)`` is the cycle's combinational view, ``step(i)`` applies the edge;
while the reset is asserted every register reads its reset value (the RTL's asynchronous reset).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum

from hwgov.compose.gm_model import GmInputs, GuaranteeableMemModel
from hwgov.verif import fp32

LFSR_RESET = 0x5A


class TileOp(IntEnum):
    NOP = 0
    WRITEW = 1
    LOADW = 2
    SCALES = 3
    MAC = 4
    CLEAR = 5


@dataclass(frozen=True)
class VntInputs:
    rst_n: bool = True
    exec_en: bool = True
    tamper_fused: bool = False
    gp_mem_valid: bool = False
    gp_mem_op: int = 0
    gp_mem_region: int = 0
    gp_mem_owner: int = 0
    gp_tenant_we: bool = False
    gp_tenant: int = 0
    gp_mode_we: bool = False
    gp_mode_nondet: bool = False
    op_valid: bool = False
    op_code: int = 0
    op_region: int = 0
    op_addr: int = 0
    op_data: int = 0
    nd_entropy: int = 0


@dataclass(frozen=True)
class VntOutputs:
    op_ready: bool
    denied: bool
    acc: int
    nondet: bool
    tenant: int
    gp_mem_ack: bool
    gp_mem_nack: bool
    mem_owned: int
    mem_attest_clean: int


def _s8(v: int) -> int:
    v &= 0xFF
    return v - 256 if v & 0x80 else v


def _s6(v: int) -> int:
    v &= 0x3F
    return v - 64 if v & 0x20 else v


def lane_terms(w: int, x: int, scales: int) -> list[int]:
    """The four exact lane products w_i * x_i * 2^s_i as binary32."""
    return [fp32.from_int(_s8(w >> (8 * i)) * _s8(x >> (8 * i)), _s6(scales >> (6 * i))) for i in range(4)]


def mac_chain(acc: int, w: int, x: int, scales: int, start: int) -> int:
    """acc plus the four lane products, added in the order start, start + 1, ... (mod 4)."""
    terms = lane_terms(w, x, scales)
    for k in range(4):
        acc = fp32.add(acc, terms[(start + k) % 4])
    return acc


@dataclass
class VerifNativeTileModel:
    nreg: int = 2
    words: int = 8
    mem: GuaranteeableMemModel = field(init=False)
    tenant: int = 0
    nondet: bool = False
    pending: bool = False
    w: int = 0
    acc: int = 0
    scales: int = 0
    lfsr: int = LFSR_RESET

    def __post_init__(self) -> None:
        self.mem = GuaranteeableMemModel(self.nreg, self.words, 32)

    def _tenant(self, i: VntInputs) -> int:
        return self.tenant if i.rst_n else 0

    def _gm(self, i: VntInputs) -> GmInputs:
        tenant = self._tenant(i)
        go = i.op_valid and i.exec_en and not i.tamper_fused
        is_mem = i.op_code in (TileOp.WRITEW, TileOp.LOADW)
        switch = i.gp_tenant_we and i.gp_tenant != tenant
        return GmInputs(
            rst_n=i.rst_n,
            clk_en=True,
            tamper_fused=i.tamper_fused,
            ctl_valid=i.gp_mem_valid,
            ctl_op=i.gp_mem_op,
            ctl_region=i.gp_mem_region,
            ctl_owner=i.gp_mem_owner,
            req_valid=go and is_mem and not switch,
            req_we=i.op_code == TileOp.WRITEW,
            req_region=i.op_region,
            req_addr=i.op_addr,
            req_wdata=i.op_data,
            req_owner=tenant,
            req_auth=i.exec_en,
        )

    def outputs(self, i: VntInputs) -> VntOutputs:
        go = i.op_valid and i.exec_en and not i.tamper_fused
        g = self.mem.outputs(self._gm(i))
        is_mem = i.op_code in (TileOp.WRITEW, TileOp.LOADW)
        live = i.rst_n
        return VntOutputs(
            op_ready=go,
            denied=go and is_mem and not g.req_grant,
            acc=self.acc if live else 0,
            nondet=self.nondet and live,
            tenant=self._tenant(i),
            gp_mem_ack=g.ctl_ack,
            gp_mem_nack=g.ctl_nack,
            mem_owned=g.owned,
            mem_attest_clean=g.attest_clean,
        )

    def step(self, i: VntInputs) -> None:
        gi = self._gm(i)
        g = self.mem.outputs(gi)
        self.mem.step(gi)
        if not i.rst_n:
            self.tenant, self.nondet, self.pending, self.w, self.acc, self.scales = 0, False, False, 0, 0, 0
            self.lfsr = LFSR_RESET
            return
        go = i.op_valid and i.exec_en and not i.tamper_fused
        switch = i.gp_tenant_we and i.gp_tenant != self.tenant
        wipe = switch or i.tamper_fused
        take = self.pending and g.rsp_valid and not wipe
        w_eff = g.rsp_rdata if take else self.w
        start = (self.lfsr & 0b11) if self.nondet else 0
        chain = mac_chain(self.acc, w_eff, i.op_data, self.scales, start)
        fb = ((self.lfsr >> 7) ^ (self.lfsr >> 5) ^ (self.lfsr >> 4) ^ (self.lfsr >> 3)) & 1
        # a wipe reseeds the reduction order, like the rest of the tile's state
        self.lfsr = LFSR_RESET if wipe else (((self.lfsr << 1) & 0xFF) | fb) ^ (i.nd_entropy & 0b11)
        if i.gp_mode_we:
            self.nondet = i.gp_mode_nondet
        if i.gp_tenant_we:
            self.tenant = i.gp_tenant
        if wipe:
            self.w = self.acc = self.scales = 0
            self.pending = False
            return
        self.pending = go and i.op_code == TileOp.LOADW and g.req_grant
        if take:
            self.w = g.rsp_rdata
        if go:
            if i.op_code == TileOp.SCALES:
                self.scales = i.op_data & 0xFF_FFFF
            elif i.op_code == TileOp.MAC:
                self.acc = chain
            elif i.op_code == TileOp.CLEAR:
                self.acc = 0
