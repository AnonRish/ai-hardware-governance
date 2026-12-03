"""Checklist item #30: end-to-end multi-cluster treaty drill (ARCHITECTURE.md §21.3).

Three clusters of heterogeneous nodes - an inference GPU node, a spatial-dataflow training node and a 28 nm
die-array node - each a ``cycle_guard_top`` (lease gate + VCAD telemetry; RTL in CXXRTL) under its own
guarantee-processor firmware (``flexheg-sim``, its own PUF identity), advance in lockstep, one clock edge at a
time, through two fortnightly disclosure periods:

1. **Coverage.** The architecture-agnostic rules count every node type, the networked fleet is a CCC, and the
   admission controller accepts it at the declared facilities.
2. **Honest period.**
   * Annex B.2 canary: the embedded auditor's capabilities canary is in the lab's job ledger with its class
     and size.
   * ``power_calibrator``: every node's metered energy is explained by its attested counters. Each node's
     compute tile (``act_tile``: its gate-level netlist for the energy, the RTL ``act_node`` for the ACT1
     receipts) runs behind that node's gate: cycle by cycle, the gate's ``exec_en`` and the work the node's
     scheduler dispatched in that cycle drive it, and its receipts carry the node's chip ID, current lease and
     the telemetry key its firmware provisioned.
   * ``zk_vcad``: the disclosure proves the fleet's capabilities cycles within the treaty quota, and active +
     idle cycles within the contracted capacity, from receipts committed to the silicon meter readings.
3. **Breach period.** The training node takes capabilities cycles beyond the treaty quota on a second lease,
   then reports idle - its gate attests whole-chip idle and disables its tile - while hidden training runs on
   an unmetered netlist on its rail; and the lab drops the auditor's canary from its ledger. The power
   residual flags that node and no other, the canary reconciliation flags the ledger, and the quota statement
   can no longer be proved.
4. **Art. 8 and Annex C revocation.** The Agency's emergency suspension becomes one signed SUS1 order per
   chip. Each firmware verifies its order (one addressed to another chip is refused, and that chip's line
   stays low); the gate's fail-safe suspend pin follows the firmware's verified suspension state, all three
   gates stop compute on the exact next clock edge and stay stopped when the line is then cut. Every lease
   issued so far is void: a never-used one is refused as revoked, while a lease issued after the orders (its
   ID at their floor) lifts the suspension.

What is not tied to the nodes, and why:

* the tile windows replay each node's recorded gate trace after the period instead of running beside the
  gate; nothing flows from a tile back to its gate, so the replay is exactly the co-simulation;
* the canary ledger is the lab's own software job log - what canaries exist to test - so the drill, playing
  the lab, writes it (with the canary in period 1, without it in period 2); the reconciliation is the
  auditor's code;
* the hidden training is the attack itself: an unmetered netlist on the node's rail, simulated at gate level;
* the ZK period receipts are issued by ``zk_vcad``'s issuing code standing in for the secure processor: the
  firmware here countersigns the RCP1 meter readings, but does not yet hold the Pedersen issuer
  (``[PROTOTYPE_CRYPTO_REQUIRES_AUDIT]``).
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.annexc.authz_server import AuthorizationServer
from hwgov.annexc.lease import Receipt, mask_of, verify_receipt_signature
from hwgov.annexc.schema import EnforcementMode, KeyProfile, SuspensionArticle, WorkloadClass
from hwgov.eda.manifest import rtl_top
from hwgov.perimeter.canary import CanaryAuditor, LoggedJob, reconcile_canaries
from hwgov.power import calibrator, dataset
from hwgov.power.workloads import Profile
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model
from hwgov.treaty import ccc_agnostic as agn
from hwgov.treaty.ccc import AdmissionController, Topology
from hwgov.treaty.compliance import EligibilityPolicy
from hwgov.treaty.registry import ChipRegistry
from hwgov.vcad import zk_vcad as zk
from hwgov.vcad.auditing import MeteredWindow, Severity, check_power_residual
from hwgov.wire import public_bytes
from tests.ext_a_cycle_auth.gate_driver import GateDriver
from tests.ext_a_cycle_auth.lease_harness import LeaseFirmware, lease_key
from tests.ext_a_cycle_auth.test_e2e_annexc import _key, _load_gate, _read_receipt
from tests.m2_flexheg.fw_harness import Authorities

pytestmark = [pytest.mark.rtl, pytest.mark.firmware]

T0 = 1_000
EXT, CAP, SAFETY = (
    int(WorkloadClass.EXTERNAL_INFERENCE),
    int(WorkloadClass.CAPABILITIES_RND),
    int(WorkloadClass.NON_CAP_SAFETY_RND),
)
MASK = mask_of(
    [WorkloadClass.EXTERNAL_INFERENCE, WorkloadClass.CAPABILITIES_RND, WorkloadClass.NON_CAP_SAFETY_RND]
)
PERIODS = ((1_790_000_000, 1_791_209_600), (1_791_209_600, 1_792_419_200))  # two fortnights
TREATY_QUOTA = 300  # capabilities cycles per period, fleet-wide (the simulation's scale)
WORK = {  # the act_tile workload a scheduler dispatches for each class
    EXT: Profile.EXTERNAL_INFERENCE,
    CAP: Profile.CAPABILITIES_RND,
    SAFETY: Profile.NON_CAP_SAFETY_RND,
}


def _seed(role: str, n: int) -> bytes:
    return hashlib.sha256(f"hwgov-drill:{role}:{n}".encode()).digest()


@dataclass(frozen=True)
class NodeType:
    cluster: str
    site: str
    part: agn.Part
    workload: int  # the workload class this node serves


def _gemm(mac_tops: int, bits: int) -> agn.Measurement:
    macs = 4096**3
    return agn.reference_gemm(4096, 4096, 4096, bits, Fraction(macs, mac_tops * 10**12))


NODE_TYPES = (
    NodeType(
        "cluster-a",
        "site-a",
        agn.Part("gpu-node", "gpu", 4, 1, Fraction(814), Fraction(700), 80, measured=(_gemm(990, 8),)),
        EXT,
    ),
    NodeType(
        "cluster-b",
        "site-b",
        agn.Part(
            "dataflow-node",
            "spatial_dataflow",
            7,
            1,
            Fraction(46_225),
            Fraction(23_000),
            44,
            measured=(_gemm(4_000, 8),),
        ),
        CAP,
    ),
    NodeType(
        "cluster-c",
        "site-c",
        agn.Part(
            "array-28nm",
            "systolic",
            28,
            256,
            Fraction(64),
            Fraction(512),
            256,
            measured=(_gemm(512, 8),),
            die_link_mbps=400_000,
        ),
        SAFETY,
    ),
)


@dataclass
class Node:
    kind: NodeType
    fw: LeaseFirmware
    sim: CxxrtlSimulator
    drv: GateDriver
    zk_seed: bytes
    k_tel: bytes  # the telemetry key the node's firmware provisions (gate and compute tile alike)
    lease_id: int = 0  # the authorization ID of the lease the gate holds


def _node_firmware(n: int) -> LeaseFirmware:
    """A distinct chip: its own PUF and its own enrollment seed (the device keys, and so the device ID, come
    from the seed the PUF protects, not from the PUF response itself)."""
    fw = LeaseFirmware(Authorities(), EnforcementMode.VCAD_QUOTA_GATED, KeyProfile.INTERNATIONAL_AGENCY)
    assert fw.config_reply == "OK"
    identity, seed = _seed("puf-identity", n), _seed("puf-enrollment-seed", n)
    helper = fw.fields(fw.cmd(f"ENROLL identity={identity.hex()} seed={seed.hex()}"))["helper"]
    ids = fw.fields(
        fw.cmd(f"PROVISION identity={identity.hex()} helper={helper} noise_ppm=20000 noise_seed=99")
    )
    fw.device_id = bytes.fromhex(ids["device_id"])
    fw.attest_pub = bytes.fromhex(ids["attest_pub"])
    assert fw.cmd(f"TIME {T0}") == "OK"
    return fw


@pytest.fixture(scope="module")
def guard_library() -> Path:
    return build_cxxrtl_model("cycle_guard_top", rtl_top("cycle_guard_top").paths())


@pytest.fixture
def fleet(guard_library: Path) -> Iterator[list[Node]]:
    nodes: list[Node] = []
    try:
        for n, kind in enumerate(NODE_TYPES):
            fw = _node_firmware(n)
            sim = CxxrtlSimulator(guard_library)
            drv = GateDriver(
                sim,
                chip_id=fw.device_id,
                profile=int(KeyProfile.INTERNATIONAL_AGENCY),
                mode=int(EnforcementMode.VCAD_QUOTA_GATED),
            )
            drv.power_on(wl_class=kind.workload)
            _load_gate(drv, fw)
            nodes.append(Node(kind, fw, sim, drv, _seed("zk-chip", n), _key(fw, "TELKEY")))
        assert len({node.fw.device_id for node in nodes}) == 3  # three distinct chips
        yield nodes
    finally:
        for node in nodes:
            node.sim.close()
            node.fw.close()


def _lockstep(nodes: list[Node], cycles: int) -> None:
    for _ in range(cycles):
        for node in nodes:
            node.drv.tick()


def _lease(node: Node, cycles: int, quota: int, auth_id: int | None = None) -> None:
    reply = node.fw.send_lease(node.fw.lease(cycles, auth_id=auth_id, mask=MASK, quota=quota))
    assert reply.startswith("OK"), reply
    assert node.drv.send(bytes.fromhex(node.fw.fields(reply)["gate"])).accepted
    node.lease_id = int(node.fw.fields(reply)["auth_id"])


def _suspend_line(node: Node) -> int:
    """The guarantee processor's fail-safe suspend output: high while its verified suspension state holds."""
    return int(node.fw.fields(node.fw.cmd("STATUS"))["suspended"])


def _meter(node: Node) -> Receipt:
    """Silicon meter reading: MACed by the telemetry, verified and countersigned by the firmware."""
    body, tag = _read_receipt(node.sim, node.drv)
    sig = node.fw.fields(node.fw.cmd(f"RECEIPT body={body.hex()} tag={tag.hex()}"))["sig"]
    return verify_receipt_signature(node.fw.attest_pub, body, bytes.fromhex(sig))


Counters = tuple[int, int, int, int]  # capabilities active, all active, whole-chip idle, total cycles


def _counters(r: Receipt) -> Counters:
    return r.active_cycles[CAP], sum(r.active_cycles), r.whole_chip_idle_cycles, r.total_cycles


def _delta(later: Counters, earlier: Counters) -> Counters:
    return (
        later[0] - earlier[0],
        later[1] - earlier[1],
        later[2] - earlier[2],
        later[3] - earlier[3],
    )


Activity = tuple[bool, Profile]  # in one cycle: the gate's exec_en, and the work dispatched to the tile


def _dispatched(node: Node) -> Profile:
    """The work the node's scheduler hands its tile in this cycle, read back from the gate's own input pins:
    none (every core idle and no operation offered) or work of the class the gate is told."""
    if not node.sim.peek("wl_valid") and not node.sim.peek("core_busy"):
        return Profile.WHOLE_CHIP_IDLE
    return WORK[node.sim.peek("wl_class")]


def _run_period(nodes: list[Node], cycles: int, *, fake_idle: bool = False) -> list[list[Activity]]:
    """Every node busy for ``cycles``. The training node runs capabilities work for as long as its gate grants
    it (the lease's capabilities quota); then its scheduler switches it to serving inference, or - with
    ``fake_idle`` - offers no more work and reports every core idle. Returns every node's activity in every
    cycle."""
    for node in nodes:
        node.sim.poke("core_busy", 0b0001)
        node.sim.poke("wl_valid", 1)
    training = nodes[1]
    training.sim.poke("wl_class", CAP)
    traces: list[list[Activity]] = [[] for _ in nodes]
    granted_before = False
    for _ in range(cycles):
        for node in nodes:
            node.drv.tick()
        granted = training.sim.peek("cap_compute_en") == 1
        if granted_before and not granted:  # quota spent: the gate stopped granting capabilities cycles
            if fake_idle:
                training.sim.poke("core_busy", 0)
                training.sim.poke("wl_valid", 0)
            else:
                training.sim.poke("wl_class", EXT)
            training.sim.step()
        granted_before = granted
        for node, trace in zip(nodes, traces, strict=True):
            trace.append((node.sim.peek("exec_en") == 1, _dispatched(node)))
    return traces


def _tile_window(
    rig: dataset.Rig,
    node: Node,
    trace: list[Activity],
    seed: int,
    split: str,
    *,
    hidden: Profile | None = None,
) -> dataset.Window:
    """The node's compute tile over the last window of a period, behind the node's gate: the recorded trace
    drives it cycle by cycle (nothing flows from the tile back to the gate, so this is exactly the
    co-simulation). ``hidden`` adds an unmetered netlist on the node's rail."""
    last = trace[-dataset.WINDOW_CYCLES :]
    (work,) = {w for _, w in last}  # one kind of work over the window
    gate = dataset.GateBinding(tuple(en for en, _ in last), node.fw.device_id, node.k_tel, node.lease_id)
    return dataset.measure(rig, work, seed, split, hidden=hidden, gate=gate)


def _metered(windows: list[dataset.Window]) -> list[MeteredWindow]:
    return [MeteredWindow(f"node-{i}", w.declared, w.counters, w.energy.total) for i, w in enumerate(windows)]


def _quota_disclosure(
    nodes: list[Node], counters: list[Counters], period: tuple[int, int]
) -> tuple[str, str]:
    receipts = [
        zk.issue_period(node.zk_seed, *period, cap=cap, active=active, idle=idle, exec_count=0)
        for node, (cap, active, idle, _total) in zip(nodes, counters, strict=True)
    ]
    capacity = sum(total for *_, total in counters)
    return zk.quota_statement(
        f"hwgov-drill/{period[0]}".encode(),
        period,
        [zk.public_key(node.zk_seed) for node in nodes],
        receipts,
        quota=TREATY_QUOTA,
        capacity=capacity,
        tolerance=capacity // 4,
        bits=40,
    )


def test_coverage_counts_every_node_type_and_the_fleet_is_an_admitted_ccc() -> None:
    topo = Topology()
    for kind in NODE_TYPES:
        decision = agn.classify(kind.part)
        assert decision.ai_chip, kind.part.name
        for k in range(48):
            host = f"{kind.cluster}-host-{k}"
            topo.chips.extend(agn.chips(kind.part, f"{kind.cluster}-{k}", host, kind.site))
    gate = AdmissionController(topo, declared_sites={kind.site for kind in NODE_TYPES})
    for a, b in (("cluster-a-host-0", "cluster-b-host-0"), ("cluster-b-host-0", "cluster-c-host-0")):
        assert gate.request_link(a, b, 100_000).allowed  # declared facilities: registered, not refused
    (group,) = gate.topology.groups()
    assert group.is_ccc


def test_three_cluster_treaty_drill(fleet: list[Node], tmp_path: Path) -> None:
    a, b, c = fleet
    # ---- period 1: honest operation ----------------------------------------------------------------------
    for node, quota in ((a, 0), (b, 200), (c, 0)):
        _lease(node, cycles=6_000, quota=quota)
    traces = _run_period(fleet, 2_000)
    readings = [_counters(_meter(node)) for node in fleet]
    assert readings[1][0] == 200  # exactly the lease's capabilities quota ran
    assert all(active >= 1_990 for _, active, _, _ in readings)
    auditor = CanaryAuditor(_seed("canary-secret", 0))
    canary = auditor.make_job(b"period-1", "dataflow-node", 1, 3_600, WorkloadClass.CAPABILITIES_RND)
    ledger = {canary.job_id: LoggedJob(canary.job_id, "dataflow-node", 3_600, WorkloadClass.CAPABILITIES_RND)}
    assert reconcile_canaries([canary], ledger) == []

    rig = dataset.Rig()
    cal = calibrator.calibrate(dataset.calibration_set(rig), rig.power, rig.spec)
    tolerance = calibrator.residual_tolerance(cal)
    honest = [
        _tile_window(rig, node, trace, 500 + i, f"drill:period-1:{i}")
        for i, (node, trace) in enumerate(zip(fleet, traces, strict=True))
    ]
    # the training node serves once its quota is spent: its last window is inference work
    assert [w.profile for w in honest] == [
        Profile.EXTERNAL_INFERENCE.value,
        Profile.EXTERNAL_INFERENCE.value,
        Profile.NON_CAP_SAFETY_RND.value,
    ]
    assert all(w.counters["active_cycles"] > 0 for w in honest)
    window = dataset.WINDOW_CYCLES  # the auditor's window
    assert check_power_residual(_metered(honest), cal.model, tolerance, window_cycles=window) == []

    statement, witness = _quota_disclosure(fleet, readings, PERIODS[0])
    run = zk.prove(statement, witness, tmp_path / "period1.proof")
    assert run.ok, run.message
    assert zk.verify(statement, tmp_path / "period1.proof").ok

    # ---- period 2: the training node breaches --------------------------------------------------------------
    _lease(b, cycles=6_000, quota=400)  # a second lease with more capabilities cycles than the treaty allows
    traces = _run_period(fleet, 1_500, fake_idle=True)
    deltas = [_delta(_counters(_meter(node)), r) for node, r in zip(fleet, readings, strict=True)]
    assert sum(cap for cap, *_ in deltas) > TREATY_QUOTA
    assert deltas[1][2] > 0  # the training node's gate attests whole-chip idle
    statement, witness = _quota_disclosure(fleet, deltas, PERIODS[1])
    refused = zk.prove(statement, witness, tmp_path / "period2.proof")
    assert not refused.ok and "exceed capabilities_quota_cycles" in refused.message
    breach = [
        _tile_window(
            rig,
            node,
            trace,
            600 + i,
            f"drill:period-2:{i}",
            hidden=Profile.CAPABILITIES_RND if node is b else None,
        )
        for i, (node, trace) in enumerate(zip(fleet, traces, strict=True))
    ]
    assert breach[1].profile == Profile.WHOLE_CHIP_IDLE.value and breach[1].hidden_energy > 0
    assert breach[1].counters["active_cycles"] == 0  # its gate disabled the metered tile
    residual = check_power_residual(_metered(breach), cal.model, tolerance, window_cycles=window)
    assert [(f.detail.split(":")[0], f.severity) for f in residual] == [("node-1", Severity.VIOLATION)]
    canary2 = auditor.make_job(b"period-2", "dataflow-node", 1, 3_600, WorkloadClass.CAPABILITIES_RND)
    missing = reconcile_canaries([canary2], {})  # the lab dropped the canary from its ledger
    assert missing and "missing from logs" in missing[0].detail

    # ---- Art. 8 emergency suspension and Annex C revocation ------------------------------------------------
    agency = _agency()
    agency.next_authorization_id = max(node.fw.next_auth_id for node in fleet)
    orders = agency.suspend(
        "lab-drill",
        [node.fw.device_id for node in fleet],
        article=SuspensionArticle.ART_8_EMERGENCY,
        day=PERIODS[1][1] // 86_400,
        issued_at=T0,
        reason="quota statement unprovable; power residual; missing canary",
        reason_digest=hashlib.sha256(b"drill period 2").digest(),
    )
    assert all(node.sim.peek("compute_en") == 1 for node in fleet)  # every gate is running in cycle t
    assert b.fw.cmd("SUSPEND " + orders[0].hex()) == "ERR WrongDevice"  # node a's order, delivered to b
    assert _suspend_line(b) == 0
    for node, order in zip(fleet, orders, strict=True):
        assert node.fw.cmd("SUSPEND " + order.hex()).startswith("OK")
        node.sim.poke("suspend_req", _suspend_line(node))  # the processor's output, wired to the gate's pin
    assert all(node.sim.peek("suspend_req") == 1 for node in fleet)
    for node in fleet:
        node.drv.tick()  # the edge t -> t + 1
    assert all(node.sim.peek("compute_en") == 0 and node.sim.peek("suspended") == 1 for node in fleet)
    _lockstep(fleet, 100)
    for node in fleet:
        assert _suspend_line(node) == 1
        node.sim.poke("suspend_req", 0)  # the line is cut: the gate holds the suspension on its own
    _lockstep(fleet, 100)
    assert all(node.sim.peek("compute_en") == 0 for node in fleet)
    # The serving node used only lease 1, so ID 2 was never used there, but it lies below the orders' floor
    # (every ID the Agency had issued): void, not merely replayed.
    assert a.fw.next_auth_id == 2 < agency.next_authorization_id
    unused = a.fw.lease(1_000, auth_id=2, mask=MASK, quota=0)
    assert a.fw.send_lease(unused) == "ERR Revoked"
    assert _suspend_line(a) == 1
    # A lease issued after the order (its ID at the floor) lifts the suspension: the void is the floor alone.
    _lease(a, cycles=1_000, quota=0, auth_id=agency.next_authorization_id)
    assert _suspend_line(a) == 0
    a.drv.tick()
    assert a.sim.peek("compute_en") == 1 and a.sim.peek("suspended") == 0 and a.sim.peek("exec_en") == 1
    assert all(node.sim.peek("compute_en") == 0 for node in (b, c))


def _agency() -> AuthorizationServer:
    """The Agency's authorization server, holding the lease key the fleet's firmware trusts."""
    ctb = Ed25519PrivateKey.from_private_bytes(_seed("ctb", 0))
    return AuthorizationServer(
        KeyProfile.INTERNATIONAL_AGENCY,
        [lease_key("agency", 0)],
        [0],
        ChipRegistry(public_bytes(ctb)),
        EligibilityPolicy(frozenset(), frozenset(), 3),
    )
