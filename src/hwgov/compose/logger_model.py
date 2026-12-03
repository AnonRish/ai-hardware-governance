"""Bit-exact, cycle-level Python twin of ``rtl/interconnect/conf_net_logger.sv`` (ARCHITECTURE.md §16.3).

The SHA-256 engine is not re-modelled cycle by cycle: its handshake (``h_ready``, ``h_busy``) is an input of
the twin, sampled from the RTL's own ``sha256_stream`` (verified against FIPS 180-4 vectors in Module 1),
while the digest the twin expects in each log record is computed with :mod:`hashlib` over the bytes the twin
buffered. A lockstep run therefore checks the logger's framing, ordering (log before release), counters,
tamper and reset behaviour, and that every logged digest is the SHA-256 of exactly the frame that is released.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import IntEnum

U64 = (1 << 64) - 1


class LogState(IntEnum):
    IDLE = 0
    RX = 1
    HASH = 2
    LOG = 3
    TX = 4
    DROP = 5
    HALT = 6


@dataclass(frozen=True)
class LogInputs:
    rst_n: bool = True
    clk_en: bool = True
    tamper_fused: bool = False
    net_en: bool = False
    tx_valid: bool = False
    tx_byte: int = 0
    tx_last: bool = False
    log_ready: bool = False
    eg_ready: bool = False
    h_ready: bool = True  # sampled from the RTL hasher
    h_busy: bool = False  # sampled from the RTL hasher
    h_done: bool = False  # sampled from the RTL hasher


@dataclass(frozen=True)
class LogOutputs:
    tx_ready: bool
    log_valid: bool
    log_seq: int
    log_len: int
    log_digest: int
    eg_valid: bool
    eg_byte: int
    eg_last: bool
    frames_logged: int
    frames_released: int
    oversize_alarm: bool
    state: LogState


@dataclass
class ConfNetLoggerModel:
    maxlen: int = 64
    state: LogState = LogState.IDLE
    buf: list[int] = field(init=False)
    length: int = 0
    txi: int = 0
    digest: int = 0
    seq: int = 0
    logged: int = 0
    released: int = 0
    alarm: bool = False

    def __post_init__(self) -> None:
        if self.maxlen < 2 or self.maxlen & (self.maxlen - 1) or self.maxlen > 32768:
            raise ValueError("MAXLEN is a power of two in [2, 32768]")
        self.buf = [0] * self.maxlen

    def reset(self) -> None:
        self.state = LogState.IDLE
        self.buf = [0] * self.maxlen
        self.length = self.txi = self.digest = self.seq = self.logged = self.released = 0
        self.alarm = False

    def outputs(self, i: LogInputs) -> LogOutputs:
        live = i.clk_en and not i.tamper_fused
        room = self.length < self.maxlen
        tx_ready = live and (
            (self.state == LogState.RX and i.h_ready and room) or self.state == LogState.DROP
        )
        eg_valid = live and i.net_en and self.state == LogState.TX
        log_valid = live and self.state == LogState.LOG
        lw_mask = (1 << (self.maxlen.bit_length())) - 1  # LW = log2(MAXLEN) + 1 bits
        return LogOutputs(
            tx_ready=tx_ready,
            log_valid=log_valid,
            log_seq=self.seq,
            log_len=self.length & 0xFFFF,
            log_digest=self.digest if log_valid else 0,
            eg_valid=eg_valid,
            eg_byte=self.buf[self.txi % self.maxlen] if eg_valid else 0,
            eg_last=eg_valid and self.txi == ((self.length - 1) & lw_mask),
            frames_logged=self.logged,
            frames_released=self.released,
            oversize_alarm=self.alarm,
            state=self.state,
        )

    def frame(self) -> bytes:
        return bytes(self.buf[: self.length])

    def step(self, i: LogInputs) -> LogOutputs:  # noqa: PLR0912 - one branch per state of the RTL case statement
        out = self.outputs(i)
        if not i.rst_n:
            self.reset()
            return out
        if not i.clk_en:
            return out
        if i.tamper_fused:
            self.state = LogState.HALT
            self.buf = [0] * self.maxlen
            self.length = self.txi = self.digest = 0
            return out
        st = self.state
        if st == LogState.IDLE:
            if i.tx_valid and self.seq != U64:
                self.state, self.length, self.txi = LogState.RX, 0, 0
        elif st == LogState.RX:
            take = out.tx_ready and i.tx_valid
            if take:
                self.buf[self.length % self.maxlen] = i.tx_byte & 0xFF
                self.length += 1
                if i.tx_last:
                    self.state = LogState.HASH
            elif i.tx_valid and self.length >= self.maxlen:
                self.alarm = True
                self.state = LogState.DROP
        elif st == LogState.HASH:
            if i.h_done or not i.h_busy:
                self.digest = int.from_bytes(hashlib.sha256(self.frame()).digest(), "big")
                self.state = LogState.LOG
        elif st == LogState.LOG:
            if i.log_ready:
                self.seq += 1
                self.logged += 1
                self.state = LogState.TX
        elif st == LogState.TX:
            if out.eg_valid and i.eg_ready:
                self.txi += 1
                if out.eg_last:
                    self.released += 1
                    self.state = LogState.IDLE
        elif st == LogState.DROP and i.tx_valid and i.tx_last:
            self.state = LogState.IDLE
        return out
