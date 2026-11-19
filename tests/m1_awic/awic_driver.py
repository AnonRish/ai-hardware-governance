"""Cycle-level host driver for the AWIC / HWIC RTL tops (CXXRTL models)."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
from collections.abc import Sequence
from dataclasses import dataclass

from hwgov.sim import CxxrtlSimulator
from tests.rtl_drivers import stream_bytes

OP_LOAD_WEIGHTS = 0x1
OP_RUN = 0x2
OP_ERASE = 0x3

# awic_weight_auth states (status[7:5])
WA_EMPTY, WA_LOAD, WA_HASH, WA_COMPARE, WA_READY, WA_WIPE, WA_LOCKED = range(7)
# awic_batch_gate states (status[4:2])
G_IDLE, G_TICKET, G_PROMPT, G_MAC, G_WAIT, G_CHECK, G_RUN = range(7)

BATCH_MAGIC = b"AWB1"


def batch_tag(key: bytes, ctr: int, tokens: Sequence[int]) -> bytes:
    """HMAC-SHA256 ticket tag over "AWB1" || ctr (u32 BE) || n (u8) || tokens."""
    message = BATCH_MAGIC + ctr.to_bytes(4, "big") + bytes([len(tokens)]) + bytes(tokens)
    return hmac.new(key, message, hashlib.sha256).digest()


@dataclass
class BatchResult:
    tokens: list[int]
    auth_fail: bool
    granted: bool
    cycles: int


class AwicDriver:
    """Drives an ``awic_top`` (or ``hwic_top``) CXXRTL model like the FlexHEG host would."""

    def __init__(self, sim: CxxrtlSimulator, mac_key: bytes, has_load_port: bool = True) -> None:
        self.sim = sim
        self.mac_key = mac_key
        self.has_load_port = has_load_port

    # -- basic signals -------------------------------------------------------------------------
    def reset(self) -> None:
        sim = self.sim
        inputs = ["cmd_valid", "cmd_op", "tk_valid", "tk_ctr", "tk_tag", "pr_valid", "pr_token", "pr_last"]
        if self.has_load_port:
            inputs += ["wl_valid", "wl_data", "wl_last"]
        for name in inputs:
            sim.poke(name, 0)
        with contextlib.suppress(KeyError):  # only DFT builds have a test_mode port
            sim.poke("test_mode", 0)
        sim.poke("mac_key", int.from_bytes(self.mac_key, "big"))
        sim.poke("rst_n", 0)
        sim.tick(3)
        sim.poke("rst_n", 1)
        sim.tick()

    def status(self) -> int:
        return self.sim.peek("status")

    def wa_state(self) -> int:
        return (self.status() >> 5) & 0x7

    def gate_state(self) -> int:
        return (self.status() >> 2) & 0x7

    def core_busy(self) -> bool:
        return bool((self.status() >> 1) & 1)

    def locked(self) -> bool:
        return bool(self.status() & 1)

    def command(self, opcode: int) -> bool:
        """Issue one command; return True if the chip rejected it."""
        self.sim.poke("cmd_valid", 1)
        self.sim.poke("cmd_op", opcode)
        self.sim.tick()
        rejected = self.sim.peek("cmd_reject") == 1  # registered one-cycle pulse after the command edge
        self.sim.poke("cmd_valid", 0)
        self.sim.poke("cmd_op", 0)
        return rejected

    # -- weight loading ------------------------------------------------------------------------
    def load_weights(self, image: bytes, max_cycles: int = 50_000) -> int:
        """LOAD_WEIGHTS + stream the image; wait until READY or LOCKED; return final wa_state."""
        rejected = self.command(OP_LOAD_WEIGHTS)
        if rejected:
            return self.wa_state()
        try:
            stream_bytes(
                self.sim,
                image,
                valid="wl_valid",
                payload="wl_data",
                last="wl_last",
                ready="wl_ready",
                max_stall=2_000,
            )
        except TimeoutError:
            # The chip stopped accepting bytes (e.g. an over-long image was detected and wiped).
            self.sim.poke("wl_valid", 0)
            self.sim.poke("wl_last", 0)
        for _ in range(max_cycles):
            if self.wa_state() in (WA_READY, WA_LOCKED):
                return self.wa_state()
            self.sim.tick()
        raise TimeoutError("weight authentication did not finish")

    # -- batches ---------------------------------------------------------------------------------
    def run_batch(
        self,
        tokens: Sequence[int],
        ctr: int | None = None,
        tag: bytes | None = None,
        max_cycles: int = 200_000,
    ) -> BatchResult:
        """RUN + ticket + prompt; collect emitted tokens until the gate returns to IDLE."""
        sim = self.sim
        counter = sim.peek("batch_ctr") if ctr is None else ctr
        ticket_tag = batch_tag(self.mac_key, counter, tokens) if tag is None else tag
        start_cycles = sim.cycles
        if self.command(OP_RUN):
            return BatchResult([], auth_fail=False, granted=False, cycles=sim.cycles - start_cycles)
        # Ticket
        sim.poke("tk_valid", 1)
        sim.poke("tk_ctr", counter)
        sim.poke("tk_tag", int.from_bytes(ticket_tag, "big"))
        sim.wait_for("tk_ready", 1, max_cycles=100)
        sim.tick()
        sim.poke("tk_valid", 0)
        # Prompt
        stream_bytes(
            sim, list(tokens), valid="pr_valid", payload="pr_token", last="pr_last", ready="pr_ready"
        )
        emitted: list[int] = []
        auth_fail = False
        granted = False
        for _ in range(max_cycles):
            if sim.peek("auth_fail"):
                auth_fail = True
            if sim.peek("out_valid"):
                emitted.append(sim.peek("out_token"))
            if self.gate_state() == G_RUN:
                granted = True
            if self.gate_state() == G_IDLE and not self.core_busy() and (granted or auth_fail):
                break
            sim.tick()
        else:
            raise TimeoutError("batch did not complete")
        sim.tick(2)
        return BatchResult(emitted, auth_fail=auth_fail, granted=granted, cycles=sim.cycles - start_cycles)
