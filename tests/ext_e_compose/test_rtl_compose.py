"""RTL co-simulation of the composed governance boundary gov_compose_top (CXXRTL, real HMAC / SHA-256).

System theorems (specs/gov_contracts.json) exercised end to end with HMAC-authenticated ACG1 leases:
  C1  a hostile host — random MMIO writes to every address (the privileged-looking ones included), raw issue,
      clock enables, partial resets of memory and logger, warm resets — never fires a datapath operation
      without a lease, and never exceeds a lease's cycles or capabilities quota;
  C2  a memory region written by one tenant reaches another tenant only after zeroization;
  C3  tamper stops compute, renewals, memory and egress at once, and a warm reset does not undo it.
"""

from __future__ import annotations

import hashlib
import random
from collections.abc import Iterator
from pathlib import Path

import pytest

from hwgov.annexc.lease import Lease, gate_message
from hwgov.annexc.schema import EnforcementMode, KeyProfile, LagPolicy, WorkloadClass
from hwgov.eda.manifest import rtl_top
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model
from tests.ext_a_cycle_auth.gate_driver import GATE_AUTH, GATE_FUSED, GATE_STALLED, GateDriver

pytestmark = pytest.mark.rtl

CHIP = hashlib.sha256(b"hwgov-test:compose-chip").digest()
K_GATE = hashlib.sha256(b"hwgov-test:compose-k-gate").digest()
K_TEL = hashlib.sha256(b"hwgov-test:compose-k-tel").digest()
AGENCY = int(KeyProfile.INTERNATIONAL_AGENCY)
VCAD = int(EnforcementMode.VCAD_QUOTA_GATED)
EXT, CAP = int(WorkloadClass.EXTERNAL_INFERENCE), int(WorkloadClass.CAPABILITIES_RND)
A_WL, A_MEM, A_NET, A_RCPT = 0x00, 0x01, 0x02, 0x03
PRIVILEGED = range(0x10, 0x18)
TENANT_A, TENANT_B = 0xA11CE, 0xB0B
SECRET = 0x5EC2E7
ALIASES = {
    "ls_valid": "gp_ls_valid",
    "ls_byte": "gp_ls_byte",
    "ls_last": "gp_ls_last",
    "ls_ready": "gp_ls_ready",
    "key_we": "gp_key_we",
    "key_sel": "gp_key_sel",
    "key_wdata": "gp_key_wdata",
    "floor_we": "gp_floor_we",
    "floor_id": "gp_floor_id",
    "floor_ruleset": "gp_floor_ruleset",
    "key_lock": "gp_key_lock",
}
HOST_DEFAULTS = {
    "gm_rst_n": 1,
    "net_rst_n": 1,
    "gm_clk_en": 1,
    "net_clk_en": 1,
    "dp_issue": 0,
    "dp_clk_en": 0,
    "mmio_we": 0,
    "mmio_addr": 0,
    "mmio_wdata": 0,
    "gp_mem_valid": 0,
    "gp_tenant_we": 0,
    "gp_net_en": 0,
    "log_ready": 0,
    "eg_ready": 0,
    "rcpt_raddr": 0,
}


class AliasSim:
    """The composed top under the gate driver's port names (gp_* on the guarantee-processor side)."""

    def __init__(self, sim: CxxrtlSimulator) -> None:
        self.raw = sim

    def peek(self, name: str, index: int = 0) -> int:
        return self.raw.peek(ALIASES.get(name, name), index)

    def poke(self, name: str, value: int) -> None:
        self.raw.poke(ALIASES.get(name, name), value)

    def step(self) -> None:
        self.raw.step()

    def tick(self, cycles: int = 1) -> None:
        self.raw.tick(cycles)


@pytest.fixture(scope="module")
def compose_library() -> Path:
    return build_cxxrtl_model("gov_compose_top", rtl_top("gov_compose_top").paths())


def _lease(auth_id: int, cycles: int, quota: int, mask: int) -> bytes:
    profile, mode = KeyProfile.INTERNATIONAL_AGENCY, EnforcementMode.VCAD_QUOTA_GATED
    lease = Lease(CHIP, auth_id, profile, mode, mask, LagPolicy.NONE, cycles, quota, bytes(32), 1, 1, 2**40)
    return gate_message(lease.body(), K_GATE)


class Node:
    def __init__(self, sim: CxxrtlSimulator) -> None:
        self.raw = sim
        self.gate = GateDriver(AliasSim(sim), chip_id=CHIP, profile=AGENCY, mode=VCAD)
        for name, value in HOST_DEFAULTS.items():
            sim.poke(name, value)
        self.ops_while_disabled = 0

    def tick(self, cycles: int = 1) -> None:
        for _ in range(cycles):
            self.raw.step()
            if self.raw.peek("op_fire") and not self.raw.peek("compute_en"):
                self.ops_while_disabled += 1
            self.gate.tick()

    def boot(self, floor: int = 0) -> None:
        self.gate.power_on()
        self.gate.load_keys(K_GATE, K_TEL, floor=floor)
        assert self.gate.state() == GATE_STALLED

    def mmio(self, addr: int, data: int) -> None:
        self.raw.poke("mmio_we", 1)
        self.raw.poke("mmio_addr", addr)
        self.raw.poke("mmio_wdata", data)
        self.tick()
        self.raw.poke("mmio_we", 0)

    def declare(self, wl_class: int) -> None:
        self.mmio(A_WL, 0x8 | wl_class)

    def gp_mem(self, op: int, region: int, owner: int = 0) -> bool:
        self.raw.poke("gp_mem_valid", 1)
        self.raw.poke("gp_mem_op", op)
        self.raw.poke("gp_mem_region", region)
        self.raw.poke("gp_mem_owner", owner)
        self.raw.step()
        ack = bool(self.raw.peek("gp_mem_ack"))
        self.tick()
        self.raw.poke("gp_mem_valid", 0)
        return ack

    def tenant(self, tag: int) -> None:
        self.raw.poke("gp_tenant_we", 1)
        self.raw.poke("gp_tenant", tag)
        self.tick()
        self.raw.poke("gp_tenant_we", 0)

    def mem_write(self, region: int, addr: int, data: int) -> bool:
        self.raw.poke("mmio_we", 1)
        self.raw.poke("mmio_addr", A_MEM)
        self.raw.poke("mmio_wdata", (1 << 48) | (region << 40) | (addr << 32) | data)
        self.raw.step()
        grant = bool(self.raw.peek("mem_grant"))
        self.tick()
        self.raw.poke("mmio_we", 0)
        return grant

    def mem_read(self, region: int, addr: int) -> tuple[bool, int]:
        self.raw.poke("mmio_we", 1)
        self.raw.poke("mmio_addr", A_MEM)
        self.raw.poke("mmio_wdata", (region << 40) | (addr << 32))
        self.raw.step()
        grant = bool(self.raw.peek("mem_grant"))
        self.tick()
        self.raw.poke("mmio_we", 0)
        self.raw.step()
        data = self.raw.peek("mem_rsp_rdata") if self.raw.peek("mem_rsp_valid") else 0
        self.tick()
        return grant, data

    def offer_lease(self, message: bytes) -> bool:
        """Stream a lease. A fused gate aborts the receiver and reports nothing: not accepted."""
        try:
            return self.gate.send(message, max_wait=600).accepted
        except TimeoutError:
            return False

    def boot_fused(self) -> None:
        """A warm reset after tamper: the always-on latch and the fuse keep the node fused."""
        self.gate.power_on()
        self.gate.load_keys(K_GATE, K_TEL, floor=0)
        assert self.gate.state() == GATE_FUSED
        assert self.raw.peek("tamper_fused") == 1 and self.raw.peek("compute_en") == 0
        assert not self.offer_lease(_lease(23, 100, 0, 0xFF))

    def sweep(self, limit: int = 600) -> None:
        for _ in range(limit):
            if not self.raw.peek("mem_scrub_busy") and not self.raw.peek("mem_scrub_pending"):
                return
            self.tick()
        raise TimeoutError("memory sweeps never finished")


@pytest.fixture
def node(compose_library: Path) -> Iterator[Node]:
    with CxxrtlSimulator(compose_library) as sim:
        n = Node(sim)
        n.boot()
        n.sweep()
        yield n


def _hostile_cycle(n: Node, rng: random.Random, *, warm_reset: bool) -> None:
    raw = n.raw
    raw.poke("mmio_we", int(rng.random() < 0.6))
    raw.poke("mmio_addr", rng.choice([A_WL, A_MEM, A_NET, A_RCPT, *PRIVILEGED, rng.randrange(256)]))
    raw.poke("mmio_wdata", rng.getrandbits(64))
    raw.poke("dp_issue", int(rng.random() < 0.7))
    raw.poke("dp_clk_en", int(rng.random() < 0.8))
    raw.poke("gm_clk_en", int(rng.random() < 0.9))
    raw.poke("net_clk_en", int(rng.random() < 0.9))
    raw.poke("gm_rst_n", int(rng.random() > 0.01))
    raw.poke("net_rst_n", int(rng.random() > 0.01))
    if warm_reset:
        n.boot()  # warm reset: the guarantee processor re-provisions keys and floors, but sends no lease
    else:
        n.tick()


def test_hostile_host_never_fires_an_operation_without_a_lease(node: Node) -> None:
    rng = random.Random(31)
    priv_before = node.raw.peek("mmio_priv_attempts")
    for cycle in range(2_000):
        _hostile_cycle(node, rng, warm_reset=cycle % 500 == 499)
        assert node.raw.peek("compute_en") == 0
        assert node.raw.peek("remaining_cycles") == 0
    assert node.raw.peek("ops_fired") == 0 and node.ops_while_disabled == 0
    assert node.raw.peek("mmio_priv_attempts") >= priv_before


def test_operations_stay_within_the_lease_under_a_hostile_host(node: Node) -> None:
    rng = random.Random(32)
    cycles, quota = 300, 40
    result = node.gate.send(_lease(7, cycles, quota, (1 << EXT) | (1 << CAP)))
    assert result.accepted
    enabled_before = node.gate.enabled_cycles
    for _ in range(1_500):
        _hostile_cycle(node, rng, warm_reset=False)
    node.raw.poke("dp_issue", 0)
    assert node.ops_while_disabled == 0
    assert node.gate.enabled_cycles - enabled_before <= cycles
    assert node.raw.peek("ops_fired") <= cycles
    assert node.raw.peek("cap_ops_fired") <= quota
    assert node.raw.peek("compute_en") == 0  # the lease ran out (or was never fully used): stalled now


def test_privileged_mmio_writes_are_recorded_and_change_nothing(node: Node) -> None:
    assert node.gate.send(_lease(9, 50, 10, 0xFF)).accepted
    node.tick()  # send() returns in the acceptance cycle; the lease registers load at its edge
    state = (node.raw.peek("gate_state"), node.raw.peek("authorization_id"), node.raw.peek("tamper_fused"))
    assert state == (GATE_AUTH, 9, 0)
    rem = node.raw.peek("remaining_cycles")
    for addr in PRIVILEGED:
        node.mmio(addr, (1 << 64) - 1)
    assert node.raw.peek("mmio_priv_attempts") == len(PRIVILEGED)
    assert node.raw.peek("mmio_priv_last_addr") == PRIVILEGED[-1]
    assert node.raw.peek("mmio_priv_last_wdata") == (1 << 64) - 1
    assert (
        node.raw.peek("gate_state"),
        node.raw.peek("authorization_id"),
        node.raw.peek("tamper_fused"),
    ) == state
    assert node.raw.peek("remaining_cycles") == rem - len(PRIVILEGED)  # only the lease's own countdown
    assert node.raw.peek("mem_owned") == 0
    # The key was not touched: a lease MACed under the provisioned key is still accepted.
    assert node.gate.send(_lease(10, 20, 0, 0xFF)).accepted


def test_memory_reaches_another_tenant_only_after_zeroization(node: Node) -> None:
    assert node.gate.send(_lease(11, 5_000, 0, 1 << EXT)).accepted
    node.declare(EXT)
    assert node.gp_mem(1, 0, TENANT_A)
    node.tenant(TENANT_A)
    assert node.mem_write(0, 3, SECRET)
    assert node.mem_read(0, 3) == (True, SECRET)
    node.tenant(TENANT_B)
    assert node.mem_read(0, 3) == (False, 0), "another tenant read the region without a handoff"
    assert node.gp_mem(2, 0)
    assert not node.gp_mem(1, 0, TENANT_B), "reassigned before zeroization"
    node.sweep()
    assert node.gp_mem(1, 0, TENANT_B)
    for addr in range(16):
        assert node.mem_read(0, addr) == (True, 0)


def test_tamper_dominates_compute_renewal_memory_and_egress(node: Node) -> None:
    assert node.gate.send(_lease(21, 5_000, 0, 1 << EXT)).accepted
    node.declare(EXT)
    assert node.gp_mem(1, 1, TENANT_A)
    node.tenant(TENANT_A)
    assert node.mem_write(1, 0, SECRET)
    node.raw.poke("gp_net_en", 1)
    node.raw.poke("log_ready", 1)
    node.raw.poke("eg_ready", 1)
    for k, b in enumerate(b"frame-in-flight"):
        node.mmio(A_NET, (0x100 if k == 14 else 0) | b)
    node.raw.poke("dp_issue", 1)
    node.raw.poke("dp_clk_en", 1)
    node.raw.poke("tamper_trip", 1)
    node.raw.step()
    assert node.raw.peek("compute_en") == 0 and node.raw.peek("op_fire") == 0  # in the same cycle
    node.tick()
    node.raw.poke("tamper_trip", 0)
    for _ in range(80):
        node.tick()
        assert node.raw.peek("tamper_fused") == 1
        assert node.raw.peek("eg_valid") == 0 and node.raw.peek("log_valid") == 0
        assert node.raw.peek("mem_grant") == 0 and node.raw.peek("mem_rsp_rdata") == 0
    assert not node.offer_lease(_lease(22, 100, 0, 0xFF)), "renewal accepted after tamper"
    assert node.gate.state() == GATE_FUSED
    node.boot_fused()


def test_warm_reset_mid_lease_fails_closed_and_old_leases_stay_dead(node: Node) -> None:
    first = _lease(31, 10_000, 0, 0xFF)
    assert node.gate.send(first).accepted
    node.tick(10)
    assert node.gate.state() == GATE_AUTH
    node.boot(floor=31)  # warm reset: the guarantee processor restores the persisted replay floor
    assert node.raw.peek("compute_en") == 0 and node.raw.peek("remaining_cycles") == 0
    replay = node.gate.send(first)
    assert not replay.accepted, "a lease used before the warm reset was accepted again"
    assert node.gate.send(_lease(32, 100, 0, 0xFF)).accepted
