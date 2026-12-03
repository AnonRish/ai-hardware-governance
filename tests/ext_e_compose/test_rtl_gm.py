"""RTL co-simulation of the Guaranteeable Memory controller (CXXRTL) against its bit-exact twin.

Contract GM.* (specs/gov_contracts.json), system theorem C2: no data survives a change of owner — a region is
assigned only after a full zeroization sweep, after every release, after any controller reset (warm or
partial: the array itself is not reset) and after tamper; accesses are granted only to the owner tag while the
requester is authorised; reads of anything else return zero.
"""

from __future__ import annotations

import random
from collections.abc import Iterator
from pathlib import Path

import pytest

from hwgov.compose.gm_model import OP_ASSIGN, OP_RELEASE, GmInputs, GuaranteeableMemModel
from hwgov.eda.manifest import rtl_top
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model

pytestmark = pytest.mark.rtl

NREG, WORDS, DW = 4, 8, 32
TENANT_A, TENANT_B = 0xA11CE, 0xB0B
SECRET = 0x5EC2E7


@pytest.fixture(scope="module")
def gm_library() -> Path:
    return build_cxxrtl_model(
        "guaranteeable_mem_ctrl",
        rtl_top("guaranteeable_mem_ctrl").paths(),
        parameters={"NREG": NREG, "WORDS": WORDS, "DW": DW},
    )


def _poke(sim: CxxrtlSimulator, i: GmInputs) -> None:
    for name, value in (
        ("rst_n", i.rst_n),
        ("clk_en", i.clk_en),
        ("tamper_fused", i.tamper_fused),
        ("ctl_valid", i.ctl_valid),
        ("ctl_op", i.ctl_op),
        ("ctl_region", i.ctl_region),
        ("ctl_owner", i.ctl_owner),
        ("req_valid", i.req_valid),
        ("req_we", i.req_we),
        ("req_region", i.req_region),
        ("req_addr", i.req_addr),
        ("req_wdata", i.req_wdata),
        ("req_owner", i.req_owner),
        ("req_auth", i.req_auth),
    ):
        sim.poke(name, int(value))


class Gm:
    """CXXRTL model and twin driven with the same inputs; every output compared in every cycle."""

    def __init__(self, sim: CxxrtlSimulator, *, initial: list[int] | None = None) -> None:
        self.sim = sim
        self.model = GuaranteeableMemModel(NREG, WORDS, DW, mem=list(initial or [0] * (NREG * WORDS)))
        if initial is not None:  # the array has no reset: preload the RTL memory with the same contents
            for idx, word in enumerate(initial):
                sim.poke_word("mem_q", idx, word)
        self.cycle = 0

    def cycle_with(self, i: GmInputs) -> dict[str, int]:
        _poke(self.sim, i)
        self.sim.step()
        want = self.model.outputs(i)
        got = {
            name: self.sim.peek(name)
            for name in (
                "ctl_ack",
                "ctl_nack",
                "req_grant",
                "rsp_valid",
                "rsp_rdata",
                "owned",
                "dirty",
                "scrub_pending",
                "attest_clean",
                "scrub_busy",
            )
        }
        if i.rst_n:
            expected = {
                "ctl_ack": int(want.ctl_ack),
                "ctl_nack": int(want.ctl_nack),
                "req_grant": int(want.req_grant),
                "rsp_valid": int(want.rsp_valid),
                "rsp_rdata": want.rsp_rdata,
                "owned": want.owned,
                "dirty": want.dirty,
                "scrub_pending": want.scrub_pending,
                "attest_clean": want.attest_clean,
                "scrub_busy": int(want.scrub_busy),
            }
            assert got == expected, f"cycle {self.cycle}: rtl {got} != twin {expected}"
            counts = self.sim.peek("erase_count")
            assert tuple((counts >> (32 * r)) & 0xFFFF_FFFF for r in range(NREG)) == want.erase_count
        self.sim.tick()
        self.model.step(i)
        self.cycle += 1
        return got

    def idle(self, cycles: int = 1, **kw: object) -> None:
        for _ in range(cycles):
            self.cycle_with(GmInputs(**kw))  # type: ignore[arg-type]

    def power_on(self) -> None:
        self.cycle_with(GmInputs(rst_n=False))
        self.cycle_with(GmInputs(rst_n=False))

    def settle(self, limit: int = 400) -> None:
        """Run until no sweep is pending or active."""
        for _ in range(limit):
            if not self.model.sact and not any(self.model.scrub):
                return
            self.idle()
        raise TimeoutError("sweeps never finished")

    def ctl(self, op: int, region: int, owner: int = 0) -> bool:
        got = self.cycle_with(GmInputs(ctl_valid=True, ctl_op=op, ctl_region=region, ctl_owner=owner))
        return bool(got["ctl_ack"])

    def write(self, region: int, addr: int, data: int, owner: int, *, auth: bool = True) -> bool:
        got = self.cycle_with(
            GmInputs(
                req_valid=True,
                req_we=True,
                req_region=region,
                req_addr=addr,
                req_wdata=data,
                req_owner=owner,
                req_auth=auth,
            )
        )
        return bool(got["req_grant"])

    def read(self, region: int, addr: int, owner: int, *, auth: bool = True) -> tuple[bool, int]:
        got = self.cycle_with(
            GmInputs(req_valid=True, req_region=region, req_addr=addr, req_owner=owner, req_auth=auth)
        )
        nxt = self.cycle_with(GmInputs())
        return bool(got["req_grant"]), int(nxt["rsp_rdata"]) if nxt["rsp_valid"] else 0


@pytest.fixture
def gm(gm_library: Path) -> Iterator[Gm]:
    with CxxrtlSimulator(gm_library) as sim:
        drv = Gm(sim)
        drv.power_on()
        drv.settle()
        yield drv


def test_power_up_sweeps_unknown_contents_before_any_assignment(gm_library: Path) -> None:
    junk = [random.Random(7).getrandbits(DW) for _ in range(NREG * WORDS)]
    with CxxrtlSimulator(gm_library) as sim:
        drv = Gm(sim, initial=junk)
        drv.power_on()
        assert not drv.ctl(OP_ASSIGN, 0, TENANT_A), "assigned before the power-up sweep"
        drv.settle()
        assert all(w == 0 for w in drv.model.mem)
        assert drv.ctl(OP_ASSIGN, 0, TENANT_A)


def test_reassignment_needs_zeroization_and_the_new_owner_reads_zeros(gm: Gm) -> None:
    assert gm.ctl(OP_ASSIGN, 1, TENANT_A)
    assert gm.write(1, 3, SECRET, TENANT_A)
    assert gm.read(1, 3, TENANT_A) == (True, SECRET)
    assert gm.ctl(OP_RELEASE, 1)
    assert not gm.ctl(OP_ASSIGN, 1, TENANT_B), "reassigned before the sweep finished"
    gm.settle()
    assert gm.model.ecount[1] == 2  # power-up sweep + the release sweep
    assert gm.ctl(OP_ASSIGN, 1, TENANT_B)
    for addr in range(WORDS):
        assert gm.read(1, addr, TENANT_B) == (True, 0)
    assert SECRET not in gm.model.mem


def test_only_the_owner_tag_with_authorisation_gets_access(gm: Gm) -> None:
    assert gm.ctl(OP_ASSIGN, 2, TENANT_A)
    assert gm.write(2, 0, SECRET, TENANT_A)
    assert gm.read(2, 0, TENANT_B) == (False, 0)  # wrong tag
    assert gm.read(2, 0, TENANT_A, auth=False) == (False, 0)  # the gate does not authorise execution
    assert not gm.write(2, 0, 0xBAD, TENANT_B)
    assert gm.read(0, 0, TENANT_A) == (False, 0)  # an unowned region
    assert gm.read(2, 0, TENANT_A) == (True, SECRET)


def test_partial_reset_drops_owners_and_forces_a_sweep(gm: Gm) -> None:
    assert gm.ctl(OP_ASSIGN, 0, TENANT_A)
    assert gm.write(0, 5, SECRET, TENANT_A)
    gm.cycle_with(GmInputs(rst_n=False))  # a partial (controller) reset: the array keeps the secret
    assert SECRET in gm.model.mem
    assert not gm.ctl(OP_ASSIGN, 0, TENANT_B)
    assert gm.read(0, 5, TENANT_A) == (False, 0)
    gm.settle()
    assert SECRET not in gm.model.mem
    assert gm.ctl(OP_ASSIGN, 0, TENANT_B)


def test_tamper_dominates_grants_reads_and_ownership(gm: Gm) -> None:
    assert gm.ctl(OP_ASSIGN, 3, TENANT_A)
    assert gm.write(3, 1, SECRET, TENANT_A)
    gm.cycle_with(GmInputs(req_valid=True, req_region=3, req_addr=1, req_owner=TENANT_A, req_auth=True))
    got = gm.cycle_with(GmInputs(tamper_fused=True))  # the read response is masked in the tamper cycle
    assert got["rsp_valid"] == 0 and got["rsp_rdata"] == 0
    for _ in range(3):
        got = gm.cycle_with(
            GmInputs(tamper_fused=True, req_valid=True, req_region=3, req_owner=TENANT_A, req_auth=True)
        )
        assert got["req_grant"] == 0
    got = gm.cycle_with(
        GmInputs(tamper_fused=True, ctl_valid=True, ctl_op=OP_ASSIGN, ctl_region=3, ctl_owner=TENANT_B)
    )
    assert got["ctl_ack"] == 0
    for _ in range(4 * (WORDS + 1)):
        gm.cycle_with(GmInputs(tamper_fused=True))
    assert gm.model.own == [False] * NREG and SECRET not in gm.model.mem


def test_frozen_clock_holds_everything_and_tamper_still_blocks(gm: Gm) -> None:
    assert gm.ctl(OP_ASSIGN, 0, TENANT_A)
    before = (list(gm.model.own), list(gm.model.mem))
    for _ in range(5):
        got = gm.cycle_with(
            GmInputs(
                clk_en=False, req_valid=True, req_we=True, req_wdata=SECRET, req_owner=TENANT_A, req_auth=True
            )
        )
        assert got["req_grant"] == 0
    assert (gm.model.own, gm.model.mem) == before
    got = gm.cycle_with(
        GmInputs(clk_en=False, tamper_fused=True, req_valid=True, req_owner=TENANT_A, req_auth=True)
    )
    assert got["req_grant"] == 0 and got["rsp_rdata"] == 0


@pytest.mark.parametrize("seed", [11, 12, 13])
def test_randomized_lockstep_matches_twin_and_no_data_crosses_owners(gm_library: Path, seed: int) -> None:
    rng = random.Random(seed)
    with CxxrtlSimulator(gm_library) as sim:
        drv = Gm(sim, initial=[rng.getrandbits(DW) for _ in range(NREG * WORDS)])
        drv.power_on()
        tampered = False
        for cycle in range(2_500):
            tampered = tampered or (seed == 13 and cycle > 2_000 and rng.random() < 0.01)
            i = GmInputs(
                rst_n=rng.random() > 0.004,
                clk_en=rng.random() > 0.1,
                tamper_fused=tampered,
                ctl_valid=rng.random() < 0.15,
                ctl_op=rng.choice([0, OP_ASSIGN, OP_ASSIGN, OP_RELEASE, 3]),
                ctl_region=rng.randrange(NREG),
                ctl_owner=rng.choice([0, TENANT_A, TENANT_B, 0xC]),
                req_valid=rng.random() < 0.5,
                req_we=rng.random() < 0.5,
                req_region=rng.randrange(NREG),
                req_addr=rng.randrange(WORDS),
                req_wdata=rng.getrandbits(DW),
                req_owner=rng.choice([TENANT_A, TENANT_B, 0xC]),
                req_auth=rng.random() < 0.8,
            )
            region = i.ctl_region
            assign = i.rst_n and drv.model.outputs(i).ctl_ack and i.ctl_op == OP_ASSIGN
            if assign:  # C2: the moment a region changes owner it holds nothing
                assert drv.model.region_words(region) == [0] * WORDS, f"cycle {cycle}"
                assert all(sim.peek("mem_q", region * WORDS + a) == 0 for a in range(WORDS))
            drv.cycle_with(i)
        assert drv.cycle == 2_502
