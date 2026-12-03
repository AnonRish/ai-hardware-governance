"""Checklist item #24: the verification-native tile - bit-exact versus DiFR (ARCHITECTURE.md §19).

* the RTL (CXXRTL) equals its Python twin on every output of every cycle (random streams with resets, tenant
  switches and tamper);
* in the fixed-order mode the accumulator is a function of the operand stream alone: two runs with different
  entropy agree bit for bit, and structurally the entropy reaches the tile's state only through the order
  select, which is constant 0 in that mode;
* partitioned runs: tenant A's job, split into explicit batches (each re-loads its weights and scales), gives
  the same output digest (SHA-256 over the accumulator after every MAC) run alone or with tenant B computing
  on the same tile between A's batches, under any entropy - and a verifier recomputing the committed batches
  with the reference arithmetic gets that digest (bit-exact recomputation, zero cross-tenant leakage);
* in the nondeterministic mode the bits vary from run to run, and every result scores DiFR <= 1 against the
  committed computation (benign floating-point reordering passes);
* a run on 4-bit-quantised weights, or with one tampered weight, scores far above 1 (rejected);
* tenant isolation: a tenant switch wipes the tile's state in the same cycle, another tenant's region is
  refused, and a region reaches a new tenant only through release -> zeroization -> assignment (it reads 0);
  the switch also reseeds the reduction-order LFSR, so a tenant's nondeterministic results do not depend on
  the previous tenant's history.
"""

from __future__ import annotations

import dataclasses
import hashlib
import random
from collections.abc import Iterable, Iterator
from pathlib import Path

import pytest

from hwgov.contracts.isolation import check_isolation
from hwgov.eda.manifest import rtl_top
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model
from hwgov.verif import difr
from hwgov.verif.tile_model import TileOp, VerifNativeTileModel, VntInputs, VntOutputs, mac_chain

pytestmark = pytest.mark.rtl

TENANT_A, TENANT_B = 0xA11CE, 0xB0B
INPUTS = tuple(f.name for f in dataclasses.fields(VntInputs))
OUTPUTS = (
    "op_ready",
    "denied",
    "acc",
    "nondet",
    "tenant",
    "gp_mem_ack",
    "gp_mem_nack",
    "mem_owned",
    "mem_attest_clean",
)


@pytest.fixture(scope="module")
def library() -> Path:
    return build_cxxrtl_model("verif_native_tile", rtl_top("verif_native_tile").paths())


class Rig:
    """The RTL and the twin in lockstep; every output compared in every cycle out of reset."""

    def __init__(self, sim: CxxrtlSimulator) -> None:
        self.sim = sim
        self.model = VerifNativeTileModel()
        self.cycle = 0

    def run(self, i: VntInputs) -> VntOutputs:
        for name in INPUTS:
            self.sim.poke(name, int(getattr(i, name)))
        self.sim.step()
        want = self.model.outputs(i)
        if i.rst_n:
            got = tuple(self.sim.peek(n) for n in OUTPUTS)
            expected = tuple(int(getattr(want, n)) for n in OUTPUTS)
            assert got == expected, f"cycle {self.cycle}: rtl {got} != twin {expected}"
        self.sim.tick()
        self.model.step(i)
        self.cycle += 1
        return want

    def reset(self) -> None:
        self.run(VntInputs(rst_n=False))
        self.run(VntInputs(rst_n=False))

    def until_clean(self, entropy: Iterator[int]) -> None:
        for _ in range(200):
            if self.run(VntInputs(nd_entropy=next(entropy))).mem_attest_clean == 0b11:
                return
        raise TimeoutError("the power-up sweep did not finish")

    def gp(self, entropy: Iterator[int], **fields: object) -> VntOutputs:
        return self.run(VntInputs(nd_entropy=next(entropy), **fields))  # type: ignore[arg-type]

    def op(
        self, entropy: Iterator[int], code: TileOp, *, region: int = 0, addr: int = 0, data: int = 0
    ) -> VntOutputs:
        return self.run(
            VntInputs(
                op_valid=True,
                op_code=int(code),
                op_region=region,
                op_addr=addr,
                op_data=data,
                nd_entropy=next(entropy),
            )
        )


def _entropy(seed: int) -> Iterator[int]:
    rng = random.Random(seed)
    while True:
        yield rng.getrandbits(2)


def _relu_word(rng: random.Random) -> int:
    return sum(rng.randint(0, 127) << (8 * i) for i in range(4))


def _scales(rng: random.Random) -> int:
    return sum(rng.randint(0, 7) << (6 * i) for i in range(4))


def _quantise4(w: int) -> int:
    out = 0
    for i in range(4):
        v = (w >> (8 * i)) & 0xFF
        v = v - 256 if v & 0x80 else v
        out |= ((max(-8, min(7, round(v / 16))) * 16) & 0xFF) << (8 * i)
    return out


def _accumulate(
    library: Path, *, nondet: bool, entropy_seed: int, weights: int, scales: int, activations: Iterable[int]
) -> int:
    """Provision tenant A with one weight word, run the MACs, return the accumulator bits."""
    ent = _entropy(entropy_seed)
    with CxxrtlSimulator(library) as sim:
        rig = Rig(sim)
        rig.reset()
        rig.until_clean(ent)
        rig.gp(ent, gp_mem_valid=True, gp_mem_op=1, gp_mem_region=0, gp_mem_owner=TENANT_A)
        rig.gp(ent, gp_tenant_we=True, gp_tenant=TENANT_A, gp_mode_we=True, gp_mode_nondet=nondet)
        assert rig.op(ent, TileOp.WRITEW, addr=3, data=weights).op_ready
        rig.op(ent, TileOp.LOADW, addr=3)
        rig.op(ent, TileOp.SCALES, data=scales)
        for x in activations:
            rig.op(ent, TileOp.MAC, data=x)
        return int(sim.peek("acc"))


def _workload(seed: int, steps: int) -> tuple[int, int, list[int]]:
    rng = random.Random(seed)
    return rng.getrandbits(32), _scales(rng), [_relu_word(rng) for _ in range(steps)]


def _committed(weights: int, scales: int, activations: list[int]) -> list[difr.MacStep]:
    return [difr.MacStep(weights, x, scales) for x in activations]


def test_fixed_mode_is_bit_exact_whatever_the_entropy(library: Path) -> None:
    w, s, xs = _workload(1, 160)
    runs = {
        _accumulate(library, nondet=False, entropy_seed=e, weights=w, scales=s, activations=xs)
        for e in range(4)
    }
    assert len(runs) == 1
    result = runs.pop()
    score = difr.score(result, _committed(w, s, xs))
    assert score.benign


Batch = tuple[int, int, list[int]]  # weights word, scales word, activation words


def _tenant_b_job(ent: Iterator[int], rig: Rig, seed: int) -> None:
    """Tenant B computes on the same tile (its own region 1): switch in, run, switch back to A."""
    rng = random.Random(seed)
    rig.gp(ent, gp_tenant_we=True, gp_tenant=TENANT_B)
    rig.op(ent, TileOp.WRITEW, region=1, addr=0, data=rng.getrandbits(32))
    rig.op(ent, TileOp.LOADW, region=1, addr=0)
    rig.op(ent, TileOp.SCALES, data=_scales(rng))
    for _ in range(12):
        rig.op(ent, TileOp.MAC, data=rng.getrandbits(32))
    assert rig.sim.peek("acc") != 0  # B really left state behind
    rig.gp(ent, gp_tenant_we=True, gp_tenant=TENANT_A)


def _digest_run(library: Path, batches: list[Batch], *, entropy_seed: int, interleave_b: bool) -> str:
    """Tenant A's job as explicit batches (CLEAR, LOADW, SCALES, MACs); SHA-256 over the accumulator after
    every MAC. With ``interleave_b`` tenant B runs its own job on the tile before each of A's batches."""
    ent = _entropy(entropy_seed)
    digest = hashlib.sha256()
    with CxxrtlSimulator(library) as sim:
        rig = Rig(sim)
        rig.reset()
        rig.until_clean(ent)
        rig.gp(ent, gp_mem_valid=True, gp_mem_op=1, gp_mem_region=0, gp_mem_owner=TENANT_A)
        rig.gp(ent, gp_mem_valid=True, gp_mem_op=1, gp_mem_region=1, gp_mem_owner=TENANT_B)
        rig.gp(ent, gp_tenant_we=True, gp_tenant=TENANT_A)  # FIXED order: the reset default
        for addr, (w, _s, _xs) in enumerate(batches):
            assert rig.op(ent, TileOp.WRITEW, region=0, addr=addr, data=w).op_ready
        for addr, (_w, s, xs) in enumerate(batches):
            if interleave_b:
                _tenant_b_job(ent, rig, 1000 * entropy_seed + addr)
            rig.op(ent, TileOp.CLEAR)
            rig.op(ent, TileOp.LOADW, region=0, addr=addr)
            rig.op(ent, TileOp.SCALES, data=s)
            for x in xs:
                rig.op(ent, TileOp.MAC, data=x)
                digest.update(int(sim.peek("acc")).to_bytes(4, "big"))
    return digest.hexdigest()


def _recomputed_digest(batches: list[Batch]) -> str:
    """The verifier's side: the committed batches through the reference binary32 arithmetic, fixed order."""
    digest = hashlib.sha256()
    for w, s, xs in batches:
        acc = 0
        for x in xs:
            acc = mac_chain(acc, w, x, s, start=0)
            digest.update(acc.to_bytes(4, "big"))
    return digest.hexdigest()


def test_partitioned_runs_give_bit_identical_digests_with_zero_cross_tenant_leakage(library: Path) -> None:
    rng = random.Random(31)
    batches = [(rng.getrandbits(32), _scales(rng), [_relu_word(rng) for _ in range(24)]) for _ in range(4)]
    expected = _recomputed_digest(batches)
    alone = _digest_run(library, batches, entropy_seed=0, interleave_b=False)
    shared = [_digest_run(library, batches, entropy_seed=e, interleave_b=True) for e in (1, 2)]
    assert alone == expected
    assert shared == [expected, expected]


def test_nondeterministic_mode_varies_and_difr_accepts_every_run(library: Path) -> None:
    varied = False
    for seed in range(2, 6):
        w, s, xs = _workload(seed, 200)
        results = {
            _accumulate(library, nondet=True, entropy_seed=e, weights=w, scales=s, activations=xs)
            for e in range(6)
        }
        varied = varied or len(results) > 1
        for bits in results:
            assert difr.score(bits, _committed(w, s, xs)).benign
    assert varied, "the nondeterministic order never changed a result"


def test_difr_rejects_quantised_weights_and_a_tampered_weight(library: Path) -> None:
    for seed in range(6, 9):
        w, s, xs = _workload(seed, 192)
        committed = _committed(w, s, xs)
        quantised = _accumulate(
            library, nondet=True, entropy_seed=seed, weights=_quantise4(w), scales=s, activations=xs
        )
        tampered = _accumulate(
            library, nondet=True, entropy_seed=seed, weights=w ^ (1 << 14), scales=s, activations=xs
        )
        for bits in (quantised, tampered):
            sc = difr.score(bits, committed)
            assert not sc.benign
            assert sc.score is None or sc.score > 10


def test_tenant_switch_wipes_state_and_memory_reaches_a_new_tenant_only_zeroised(library: Path) -> None:
    ent = _entropy(11)
    with CxxrtlSimulator(library) as sim:
        rig = Rig(sim)
        rig.reset()
        rig.until_clean(ent)
        rig.gp(ent, gp_mem_valid=True, gp_mem_op=1, gp_mem_region=0, gp_mem_owner=TENANT_A)
        rig.gp(ent, gp_tenant_we=True, gp_tenant=TENANT_A)
        rig.op(ent, TileOp.WRITEW, addr=1, data=0x7F7F_7F7F)
        rig.op(ent, TileOp.LOADW, addr=1)
        rig.op(ent, TileOp.SCALES, data=0)
        rig.op(ent, TileOp.MAC, data=0x0101_0101)
        assert sim.peek("acc") != 0
        rig.gp(ent, gp_tenant_we=True, gp_tenant=TENANT_B)  # switch: wiped in the same cycle
        assert sim.peek("acc") == 0
        assert rig.op(ent, TileOp.LOADW, region=0, addr=1).denied  # A's region is not B's
        rig.gp(ent, gp_mem_valid=True, gp_mem_op=2, gp_mem_region=0, gp_mem_owner=TENANT_A)  # release
        for _ in range(40):
            if rig.run(VntInputs(nd_entropy=next(ent))).mem_attest_clean & 1:
                break
        assert rig.gp(ent, gp_mem_valid=True, gp_mem_op=1, gp_mem_region=0, gp_mem_owner=TENANT_B).gp_mem_ack
        rig.op(ent, TileOp.LOADW, region=0, addr=1)
        rig.op(ent, TileOp.MAC, data=0x0101_0101)
        assert sim.peek("acc") == 0  # B's weights are the zeroised words


def _after_a_history(library: Path, history_seed: int, history_cycles: int) -> tuple[int, int, int]:
    """Tenant A in the nondeterministic mode for a history (its entropy and length vary), then tenant B's job
    with the same entropy from the switch on. Returns the order LFSR before and after the switch, and B's
    accumulator."""
    w, s, xs = _workload(41, 96)
    before, after = _entropy(history_seed), _entropy(99)
    with CxxrtlSimulator(library) as sim:
        rig = Rig(sim)
        rig.reset()
        rig.until_clean(before)
        rig.gp(before, gp_mem_valid=True, gp_mem_op=1, gp_mem_region=1, gp_mem_owner=TENANT_B)
        rig.gp(before, gp_tenant_we=True, gp_tenant=TENANT_A, gp_mode_we=True, gp_mode_nondet=True)
        for _ in range(history_cycles):
            rig.run(VntInputs(nd_entropy=next(before)))
        lfsr_before = int(sim.peek("lfsr_q"))
        rig.gp(after, gp_tenant_we=True, gp_tenant=TENANT_B)  # the switch
        lfsr_after = int(sim.peek("lfsr_q"))
        rig.op(after, TileOp.WRITEW, region=1, addr=0, data=w)
        rig.op(after, TileOp.LOADW, region=1, addr=0)
        rig.op(after, TileOp.SCALES, data=s)
        for x in xs:
            rig.op(after, TileOp.MAC, data=x)
        return lfsr_before, lfsr_after, int(sim.peek("acc"))


def test_a_tenant_switch_reseeds_the_reduction_order(library: Path) -> None:
    """The order LFSR is tile state like the accumulator: a switch reseeds it, so tenant B's nondeterministic
    results do not depend on what tenant A ran, or what entropy arrived, before the switch."""
    runs = [_after_a_history(library, seed, cycles) for seed, cycles in ((3, 37), (4, 90), (5, 151))]
    assert len({before for before, _, _ in runs}) == 3  # the histories left the LFSR in different states
    assert {after for _, after, _ in runs} == {0x5A}  # the seed, in the cycle after the switch
    assert len({acc for _, _, acc in runs}) == 1  # B's results are bit-identical


def test_randomised_lockstep_with_resets_switches_and_tamper(library: Path) -> None:
    rng = random.Random(21)
    with CxxrtlSimulator(library) as sim:
        rig = Rig(sim)
        rig.reset()
        tamper = False
        for c in range(4_000):
            tamper = tamper or (c > 3_600 and rng.random() < 0.01)
            rig.run(
                VntInputs(
                    rst_n=rng.random() > 0.002,
                    exec_en=rng.random() < 0.9,
                    tamper_fused=tamper,
                    gp_mem_valid=rng.random() < 0.05,
                    gp_mem_op=rng.choice((1, 2)),
                    gp_mem_region=rng.randrange(2),
                    gp_mem_owner=rng.choice((TENANT_A, TENANT_B, 0)),
                    gp_tenant_we=rng.random() < 0.02,
                    gp_tenant=rng.choice((TENANT_A, TENANT_B)),
                    gp_mode_we=rng.random() < 0.01,
                    gp_mode_nondet=rng.random() < 0.5,
                    op_valid=rng.random() < 0.8,
                    op_code=rng.randrange(6),
                    op_region=rng.randrange(2),
                    op_addr=rng.randrange(8),
                    op_data=rng.getrandbits(32),
                    nd_entropy=rng.getrandbits(2),
                )
            )


def test_entropy_reaches_the_state_only_through_the_order_select() -> None:
    top = rtl_top("verif_native_tile")
    protected = ("acc_q", "w_q", "scales_q", "pending_q", "tenant_q", "nondet_q", "u_mem.")
    report = check_isolation(top, untrusted=("nd_entropy",), cuts=("start",), protected=protected)
    assert report.isolated, report.reached
    leaky = check_isolation(top, untrusted=("nd_entropy",), cuts=("tenant_q",), protected=protected)
    assert not leaky.isolated  # without the cut, the order select does carry entropy into the accumulator
