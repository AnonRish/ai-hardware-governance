"""End-to-end cross-layer chain (checklist #10 and #23):

  Python authority signs ACL1  ->  Rust firmware verifies, emits ACG1 (HMAC under K_gate)  ->  RTL guard
  (cycle_guard_top / awic_leased_top) verifies the MAC and enforces the cycles  ->  RTL telemetry emits an
  RCP1 receipt (HMAC under K_tel)  ->  firmware checks the MAC and countersigns  ->  Python auditor verifies.

Keys reach the RTL through the simulator's key-bus commands (GATEKEY / TELKEY / SESSIONKEY), which model the
in-enclosure bus; on hardware they are never host-visible.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from hwgov.annexc.lease import Receipt, verify_receipt_signature
from hwgov.annexc.schema import EnforcementMode, KeyProfile, SuspensionArticle, WorkloadClass
from hwgov.awic.model import AwicGoldenModel
from hwgov.awic.weights import load_reference
from hwgov.eda.manifest import rtl_top
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model
from tests.ext_a_cycle_auth.gate_driver import GATE_STALLED, GateDriver
from tests.ext_a_cycle_auth.lease_harness import LeaseFirmware
from tests.m1_awic.awic_driver import OP_LOAD_WEIGHTS, OP_RUN, WA_READY
from tests.m2_flexheg.fw_harness import Authorities

pytestmark = [pytest.mark.rtl, pytest.mark.firmware]

T0 = 1_000
EXT = int(WorkloadClass.EXTERNAL_INFERENCE)


@pytest.fixture(scope="module")
def guard_library() -> Path:
    return build_cxxrtl_model("cycle_guard_top", rtl_top("cycle_guard_top").paths())


@pytest.fixture(scope="module")
def leased_awic_library() -> Path:
    return build_cxxrtl_model("awic_leased_top", rtl_top("awic_leased_top").paths())


def _firmware(profile: KeyProfile = KeyProfile.INTERNATIONAL_AGENCY) -> LeaseFirmware:
    fw = LeaseFirmware(Authorities(), EnforcementMode.ANNEX_C_CYCLE_LEASE, profile)
    assert fw.config_reply == "OK"
    fw.provision_device()
    assert fw.cmd(f"TIME {T0}") == "OK"
    return fw


def _key(fw: LeaseFirmware, command: str) -> bytes:
    return bytes.fromhex(fw.fields(fw.cmd(command))["key"])


def _load_gate(drv: GateDriver, fw: LeaseFirmware) -> None:
    """The guarantee processor's restore contract after every gate reset: K_gate and K_tel, then the persisted
    replay and ruleset floors (GATEKEY), then key_lock."""
    gate = fw.fields(fw.cmd("GATEKEY"))
    drv.load_keys(
        bytes.fromhex(gate["key"]),
        _key(fw, "TELKEY"),
        floor=int(gate["floor"]),
        ruleset_floor=int(gate["ruleset"]),
    )


def _gate_bytes(fw: LeaseFirmware, cycles: int) -> bytes:
    reply = fw.send_lease(fw.lease(cycles))
    assert reply.startswith("OK"), reply
    return bytes.fromhex(fw.fields(reply)["gate"])


def _read_receipt(sim: CxxrtlSimulator, drv: GateDriver) -> tuple[bytes, bytes]:
    sim.poke("rcpt_req", 1)
    drv.tick()
    sim.poke("rcpt_req", 0)
    for _ in range(5_000):
        if sim.peek("rcpt_done"):
            break
        drv.tick()
    else:
        raise TimeoutError("receipt not produced")
    body = bytearray()
    for index in range(176):
        sim.poke("rcpt_raddr", index)
        sim.step()
        body.append(sim.peek("rcpt_rdata"))
    return bytes(body), sim.peek("rcpt_tag").to_bytes(32, "big")


def test_signed_lease_to_silicon_to_signed_receipt(guard_library: Path) -> None:
    fw = _firmware()
    try:
        with CxxrtlSimulator(guard_library) as sim:
            drv = GateDriver(
                sim,
                chip_id=fw.device_id,
                profile=int(KeyProfile.INTERNATIONAL_AGENCY),
                mode=int(EnforcementMode.ANNEX_C_CYCLE_LEASE),
            )
            drv.power_on(wl_class=EXT)
            _load_gate(drv, fw)
            sim.poke("core_busy", 0b0001)
            # 1. Python-signed lease -> firmware -> silicon: exactly N enabled cycles.
            assert drv.send(_gate_bytes(fw, 64)).accepted
            trace = []
            for _ in range(80):
                drv.tick()
                trace.append(sim.peek("compute_en"))
            assert trace == [1] * 64 + [0] * 16
            assert drv.state() == GATE_STALLED
            # 2. A fresh lease (ID 2) is accepted; the same ACG1 bytes replayed on the bus are refused by
            #    silicon, and the same ACL1 replayed to the firmware is refused there too.
            second = _gate_bytes(fw, 10)
            assert drv.send(second).accepted
            drv.tick(20)
            replayed = drv.send(second)
            assert not replayed.accepted and replayed.reason == 10  # Reject.REPLAY
            assert fw.send_lease(fw.lease(10, auth_id=2)) == "ERR Replay"
            # 3. Silicon meter reading, MACed with K_tel, countersigned by the firmware, verified by Python.
            body, tag = _read_receipt(sim, drv)
            sig = fw.fields(fw.cmd(f"RECEIPT body={body.hex()} tag={tag.hex()}"))["sig"]
            receipt = verify_receipt_signature(fw.attest_pub, body, bytes.fromhex(sig))
            assert receipt.chip_id == fw.device_id and receipt.authorization_id == 2
            assert receipt.active_cycles[EXT] == 64 + 10  # every enabled cycle executed (wl_valid, busy core)
            assert sum(receipt.active_cycles) == receipt.active_cycles[EXT]
            # A forged receipt (meter edited after the MAC) is refused by the firmware.
            forged = bytearray(body)
            forged[95] ^= 1
            assert fw.cmd(f"RECEIPT body={bytes(forged).hex()} tag={tag.hex()}") == "ERR BadSignature"
            assert Receipt.parse(body).stalled_cycles > 0
    finally:
        fw.close()


def test_firmware_suspension_stalls_silicon_and_a_new_lease_resumes(guard_library: Path) -> None:
    fw = _firmware(KeyProfile.DOMESTIC_STATE)
    try:
        with CxxrtlSimulator(guard_library) as sim:
            drv = GateDriver(
                sim,
                chip_id=fw.device_id,
                profile=int(KeyProfile.DOMESTIC_STATE),
                mode=int(EnforcementMode.ANNEX_C_CYCLE_LEASE),
            )
            drv.power_on()
            _load_gate(drv, fw)
            assert drv.send(_gate_bytes(fw, 10_000)).accepted
            drv.tick(5)
            # The firmware verifies the signed Art. 8 order, then raises the fail-safe suspend line.
            assert fw.send_suspension(SuspensionArticle.ART_8_EMERGENCY).startswith("OK")
            sim.poke("suspend_req", 1)
            drv.tick()
            sim.poke("suspend_req", 0)
            assert sim.peek("compute_en") == 0 and sim.peek("suspended") == 1
            drv.tick(100)
            assert sim.peek("compute_en") == 0 and sim.peek("tamper_fused") == 0
            assert drv.send(_gate_bytes(fw, 33)).accepted
            enabled = 0
            for _ in range(40):
                drv.tick()
                enabled += sim.peek("compute_en")
            assert enabled == 33
    finally:
        fw.close()


def test_power_cycling_processor_and_gate_keeps_every_used_lease_dead(guard_library: Path) -> None:
    """Gate 3 finding 2 across the layers: after a power cycle of the guarantee processor and the gate, the
    old ACG1 bytes fail in silicon (per-boot K_gate), the old signed ACL1 fails in firmware (persisted
    window), the gate is restored with the persisted floor, and a fresh lease works end to end."""
    fw = _firmware()
    try:
        with CxxrtlSimulator(guard_library) as sim:
            drv = GateDriver(
                sim,
                chip_id=fw.device_id,
                profile=int(KeyProfile.INTERNATIONAL_AGENCY),
                mode=int(EnforcementMode.ANNEX_C_CYCLE_LEASE),
            )
            drv.power_on(wl_class=EXT)
            _load_gate(drv, fw)
            lease = fw.lease(20)
            old_acg1 = bytes.fromhex(fw.fields(fw.send_lease(lease))["gate"])
            assert drv.send(old_acg1).accepted
            drv.tick(30)
            fw.power_cycle()
            drv.power_on(wl_class=EXT)
            assert sim.peek("replay_hwm") == 0  # the gate's own window is volatile ...
            _load_gate(drv, fw)
            assert sim.peek("replay_hwm") == 1  # ... and restored from the processor's persisted state
            replayed = drv.send(old_acg1)
            assert (replayed.accepted, replayed.reason) == (False, 2)  # Reject.TAG: new K_gate after boot
            assert fw.send_lease(lease) == "ERR Replay"
            assert drv.send(_gate_bytes(fw, 7)).accepted
            enabled = 0
            for _ in range(12):
                drv.tick()
                enabled += sim.peek("compute_en")
            assert enabled == 7
    finally:
        fw.close()


# --- the AWIC behind the lease: frozen mid-inference, resumed by renewal ------------------------------------


class LeasedAwic:
    """AWIC host operations on awic_leased_top; tokens are sampled only on cycles the AWIC advanced."""

    def __init__(self, sim: CxxrtlSimulator, drv: GateDriver) -> None:
        self.sim, self.drv = sim, drv
        for name in (
            "cmd_valid",
            "cmd_op",
            "wt_valid",
            "wt_data",
            "wt_last",
            "tk_valid",
            "tk_ctr",
            "tk_tag",
            "pr_valid",
            "pr_token",
            "pr_last",
        ):
            sim.poke(name, 0)
        self.tokens: list[int] = []
        self.edges = sim.peek("datapath_edges")

    def tick(self, n: int = 1) -> None:
        for _ in range(n):
            self.drv.tick()
            edges = self.sim.peek("datapath_edges")
            if edges != self.edges and self.sim.peek("out_valid"):
                self.tokens.append(self.sim.peek("out_token"))
            self.edges = edges

    def command(self, op: int) -> None:
        self.sim.poke("cmd_valid", 1)
        self.sim.poke("cmd_op", op)
        self.tick()
        self.sim.poke("cmd_valid", 0)

    def stream(
        self, data: list[int], *, valid: str, payload: str, last: str, ready: str, max_stall: int = 2_000
    ) -> None:
        index = stall = 0
        while index < len(data):
            self.sim.poke(valid, 1)
            self.sim.poke(payload, data[index])
            self.sim.poke(last, int(index == len(data) - 1))
            self.sim.step()
            accepted = self.sim.peek(ready) == 1
            self.tick()
            if accepted:
                index, stall = index + 1, 0
            else:
                stall += 1
                if stall > max_stall:
                    raise TimeoutError(f"{ready} stuck low at item {index}")
        self.sim.poke(valid, 0)
        self.sim.poke(last, 0)

    def ticket(self, ctr: int, tag: int, max_wait: int = 100) -> None:
        """Hold the batch ticket until the chip takes it (tk_ready), as the Module 1 host driver does."""
        self.sim.poke("tk_valid", 1)
        self.sim.poke("tk_ctr", ctr)
        self.sim.poke("tk_tag", tag)
        for _ in range(max_wait):
            self.sim.step()
            if self.sim.peek("tk_ready"):
                break
            self.tick()
        else:
            raise TimeoutError("tk_ready never asserted")
        self.tick()
        self.sim.poke("tk_valid", 0)

    def wa_state(self) -> int:
        return (self.sim.peek("status") >> 5) & 0x7


def test_awic_freezes_exactly_when_the_lease_runs_out_and_resumes_on_renewal(
    leased_awic_library: Path,
) -> None:
    auth = Authorities()
    fw = LeaseFirmware(auth, EnforcementMode.ANNEX_C_CYCLE_LEASE, KeyProfile.INTERNATIONAL_AGENCY)
    try:
        fw.provision_device()
        assert fw.cmd(f"TIME {T0}") == "OK"
        session_key = _key(fw, "SESSIONKEY")
        reference = load_reference()
        prompt = [3, 1, 4]
        # gclk = clk & en_n is a derived clock: one extra eval per edge makes its edges visible (hwgov.sim).
        with CxxrtlSimulator(leased_awic_library, derived_clock_levels=1) as sim:
            drv = GateDriver(
                sim,
                chip_id=fw.device_id,
                profile=int(KeyProfile.INTERNATIONAL_AGENCY),
                mode=int(EnforcementMode.ANNEX_C_CYCLE_LEASE),
            )
            sim.poke("mac_key", int.from_bytes(session_key, "big"))
            drv.power_on(wl_class=EXT)
            _load_gate(drv, fw)
            awic = LeasedAwic(sim, drv)
            # Lease A: plenty of cycles to load and authenticate the weights.
            assert drv.send(_gate_bytes(fw, 50_000)).accepted
            awic.tick()
            awic.command(OP_LOAD_WEIGHTS)
            awic.stream(
                list(reference.to_bytes()),
                valid="wt_valid",
                payload="wt_data",
                last="wt_last",
                ready="wt_ready",
            )
            for _ in range(20_000):
                if awic.wa_state() == WA_READY:
                    break
                awic.tick()
            assert awic.wa_state() == WA_READY
            # Lease B: only 300 cycles — far fewer than one batch needs.
            assert drv.send(_gate_bytes(fw, 300)).accepted
            awic.tick()
            edges_at_b = sim.peek("datapath_edges")
            cls, sig = auth.classifier.classify(0, prompt)
            ticket = fw.fields(
                fw.cmd(f"AUTHORIZE body={cls.body().hex()} sig={sig.hex()} tokens={bytes(prompt).hex()}")
            )
            awic.command(OP_RUN)
            awic.ticket(int(ticket["ctr"]), int(ticket["tag"], 16))
            awic.stream(prompt, valid="pr_valid", payload="pr_token", last="pr_last", ready="pr_ready")
            awic.tick(2_000)
            # Exactly 300 datapath clock edges under lease B (the edge at its acceptance belonged to lease A),
            # then the AWIC is frozen: no trailing operation.
            assert sim.peek("datapath_edges") - edges_at_b == 300
            frozen_status, frozen_edges = sim.peek("status"), sim.peek("datapath_edges")
            awic.tick(500)
            assert (sim.peek("status"), sim.peek("datapath_edges")) == (frozen_status, frozen_edges)
            assert sim.peek("compute_en") == 0 and sim.peek("tamper_fused") == 0
            assert awic.tokens == []  # not finished: the inference is suspended mid-flight
            # Lease C: renewal resumes the frozen inference exactly where it stopped.
            expected = AwicGoldenModel(reference).run(prompt)
            assert drv.send(_gate_bytes(fw, 200_000)).accepted
            for _ in range(200_000):
                awic.tick()
                if len(awic.tokens) == len(expected):
                    break
            assert awic.tokens == expected
    finally:
        fw.close()
