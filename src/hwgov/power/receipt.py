"""ACT1 activity receipts (``specs/protocol_schema.json``, ``rtl/compute/act_telemetry.sv``).

Silicon MACs every ACT1 body with K_tel (HMAC-SHA256). ``verify`` accepts a body only with its tag under the
key and only if the counters satisfy the schema's constraints; ``delta`` turns two receipts of one chip into
the window's activity (the counters are cumulative and monotonic, anything else is tampering or replay).
Nothing downstream - the power calibrator, the residual detectors - reads a counter from anywhere else.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from dataclasses import dataclass

from hwgov.annexc import schema as protocol
from hwgov.power.tile_model import COUNTERS


class ReceiptError(ValueError):
    pass


def _spec() -> protocol.MessageSpec:
    return protocol.SCHEMA.message("ACT1")


@dataclass(frozen=True)
class ActivityReceipt:
    chip_id: bytes
    authorization_id: int
    receipt_seq: int
    mac_lanes: int
    counters: Mapping[str, int]  # every name of COUNTERS

    def body(self) -> bytes:
        try:
            return protocol.encode(
                _spec(),
                {
                    "chip_id": self.chip_id,
                    "authorization_id": self.authorization_id,
                    "receipt_seq": self.receipt_seq,
                    "mac_lanes": self.mac_lanes,
                    **{name: self.counters[name] for name in COUNTERS},
                },
            )
        except (protocol.SchemaError, KeyError) as exc:
            raise ReceiptError(str(exc)) from exc

    @classmethod
    def parse(cls, body: bytes) -> ActivityReceipt:
        try:
            v = protocol.decode(_spec(), body)
        except protocol.SchemaError as exc:
            raise ReceiptError(str(exc)) from exc

        def u(name: str) -> int:
            value = v[name]
            if not isinstance(value, int):
                raise ReceiptError(f"{name} is not an integer")
            return value

        chip = v["chip_id"]
        if not isinstance(chip, bytes):
            raise ReceiptError("chip_id is not bytes")
        return cls(chip, u("authorization_id"), u("receipt_seq"), u("mac_lanes"), {n: u(n) for n in COUNTERS})


def tag(body: bytes, k_tel: bytes) -> bytes:
    return hmac.new(k_tel, body, hashlib.sha256).digest()


def verify(body: bytes, received_tag: bytes, k_tel: bytes) -> ActivityReceipt:
    """The receipt, if its tag is K_tel's MAC of the body and its counters are consistent."""
    if not hmac.compare_digest(tag(body, k_tel), received_tag):
        raise ReceiptError("ACT1 tag does not verify")
    r = ActivityReceipt.parse(body)
    c = r.counters
    if c["active_cycles"] + c["whole_chip_idle_cycles"] + c["stall_cycles"] > c["total_cycles"]:
        raise ReceiptError("active + idle + stall cycles exceed total cycles")
    if max(c["sram_reads"], c["sram_writes"], c["interconnect_flits"]) > c["active_cycles"]:
        raise ReceiptError("more reads / writes / flits than active cycles")
    if c["mac_ops"] > r.mac_lanes * c["active_cycles"]:
        raise ReceiptError("more MAC operations than the lanes can execute")
    return r


def delta(older: ActivityReceipt, newer: ActivityReceipt) -> dict[str, int]:
    """Counter increments between two consecutive receipts of one chip under one authorization. Consecutive:
    the auditor's windows tile a chip's receipts, so a receipt requested in between and withheld shows as a
    gap. ACT1 carries no reset epoch (``receipt_seq`` restarts at a warm reset), so a window must also lie
    within one authorization (THREAT_MODEL_AND_ASSUMPTIONS.md section 8.4: what that does not exclude)."""
    if older.chip_id != newer.chip_id:
        raise ReceiptError("receipts from different chips")
    if older.authorization_id != newer.authorization_id:
        raise ReceiptError("receipts under different authorizations")
    if newer.receipt_seq <= older.receipt_seq:
        raise ReceiptError("receipt sequence did not increase (replay or reorder)")
    if newer.receipt_seq != older.receipt_seq + 1:
        raise ReceiptError("receipts are not consecutive (one in between was withheld)")
    if older.mac_lanes != newer.mac_lanes:
        raise ReceiptError("the MAC lane count changed")
    out = {name: newer.counters[name] - older.counters[name] for name in COUNTERS}
    if any(v < 0 for v in out.values()):
        raise ReceiptError("an activity counter decreased between receipts")
    return out
