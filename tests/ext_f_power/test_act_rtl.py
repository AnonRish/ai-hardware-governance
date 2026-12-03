"""act_tile against its Python twin, and ACT1 receipts end to end (ARCHITECTURE.md §18).

* the tile's RTL (CXXRTL) and ``hwgov.power.tile_model`` agree on every output in every cycle of random and
  profile streams, resets included;
* ``act1_pkg.sv`` places every ACT1 field at its ``specs/protocol_schema.json`` offset;
* ``act_node`` receipts are bit-exact: the body equals the twin's counters encoded by the schema codec, the
  tag is HMAC-SHA256 under K_tel, a single flipped bit fails verification, and a window's two receipts are
  refused on replay or reorder, from different chips or authorizations, with a receipt withheld in between
  (not consecutive), and with a decreasing counter.
"""

from __future__ import annotations

import hashlib
import random
import re
from collections.abc import Iterator
from pathlib import Path

import pytest

from hwgov.annexc.schema import SCHEMA
from hwgov.eda.manifest import rtl_top
from hwgov.power import receipt
from hwgov.power.tile_model import COUNTERS, Op, TileInputs, TileModel
from hwgov.power.workloads import Profile, warmup, window
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model
from hwgov.sim.toolchain import repo_root

pytestmark = pytest.mark.rtl

INPUTS = ("rst_n", "exec_en", "op_valid", "op_code", "op_addr", "op_data", "fo_ready", "fi_valid", "fi_data")
K_TEL = bytes(range(0xA0, 0xC0))
CHIP = hashlib.sha256(b"act rtl test chip").digest()


@pytest.fixture(scope="module")
def tile_library() -> Path:
    return build_cxxrtl_model("act_tile", rtl_top("act_tile").paths())


@pytest.fixture(scope="module")
def node_library() -> Path:
    return build_cxxrtl_model("act_node", rtl_top("act_node").paths())


def _poke(sim: CxxrtlSimulator, i: TileInputs) -> None:
    for name in INPUTS:
        sim.poke(name, int(getattr(i, name)))


def _check(sim: CxxrtlSimulator, model: TileModel, i: TileInputs, cycle: int) -> None:
    want = model.outputs(i)
    got = (
        sim.peek("op_ready"),
        sim.peek("fo_valid"),
        sim.peek("fo_data"),
        sim.peek("fi_ready"),
        sim.peek("clk_gate_en"),
        tuple(sim.peek(n) for n in COUNTERS),
    )
    expected = (
        int(want.op_ready),
        int(want.fo_valid),
        want.fo_data,
        int(want.fi_ready),
        int(want.clk_gate_en),
        want.counters,
    )
    assert got == expected, f"cycle {cycle}: rtl {got} != twin {expected}"


def _lockstep(library: Path, rows: list[TileInputs]) -> TileModel:
    """Every output in every cycle out of reset (as in the Extension E suites: CXXRTL applies an asserted
    asynchronous reset at the next edge, so the combinational view during reset cycles is not compared; the
    state after them is, from the next cycle on)."""
    model = TileModel()
    with CxxrtlSimulator(library) as sim:
        for c, i in enumerate(rows):
            _poke(sim, i)
            sim.step()
            if i.rst_n:
                _check(sim, model, i, c)
            sim.tick()
            model.step(i)
    return model


def _random_rows(seed: int, cycles: int) -> Iterator[TileInputs]:
    rng = random.Random(seed)
    for c in range(cycles):
        idle_stretch = (c // 200) % 3 == 2
        yield TileInputs(
            rst_n=c >= 2 and rng.random() > 0.002,
            exec_en=rng.random() < 0.9,
            op_valid=not idle_stretch and rng.random() < 0.75,
            op_code=rng.randrange(8),
            op_addr=rng.randrange(32),
            op_data=rng.getrandbits(32),
            fo_ready=rng.random() < 0.7,
            fi_valid=rng.random() < 0.7,
            fi_data=rng.getrandbits(32),
        )


@pytest.mark.parametrize("seed", [31, 32, 33])
def test_rtl_matches_twin_on_random_streams(tile_library: Path, seed: int) -> None:
    model = _lockstep(tile_library, list(_random_rows(seed, 3_000)))
    assert model.counters[0] > 0


@pytest.mark.parametrize("profile", list(Profile))
def test_rtl_matches_twin_on_every_profile(tile_library: Path, profile: Profile) -> None:
    rows = [TileInputs(rst_n=False), *warmup(profile, 7), *window(profile, 7, 600)]
    model = _lockstep(tile_library, rows)
    c = dict(zip(COUNTERS, model.counters, strict=True))
    assert c["active_cycles"] + c["whole_chip_idle_cycles"] + c["stall_cycles"] <= c["total_cycles"]


_LOCALPARAM = re.compile(r"localparam\s+(?:int unsigned|logic\s*\[[^\]]+\])\s+(\w+)\s*=\s*([^;]+);")


def test_act1_package_matches_schema() -> None:
    text = (repo_root() / "rtl" / "compute" / "act1_pkg.sv").read_text(encoding="utf-8")
    pkg = {name: value.strip() for name, value in _LOCALPARAM.findall(text)}
    spec = SCHEMA.message("ACT1")
    names = {
        "MAGIC": "magic",
        "CHIP": "chip_id",
        "AUTH_ID": "authorization_id",
        "SEQ": "receipt_seq",
        "LANES": "mac_lanes",
        "TOTAL": "total_cycles",
        "ACTIVE": "active_cycles",
        "IDLE": "whole_chip_idle_cycles",
        "READS": "sram_reads",
        "WRITES": "sram_writes",
        "FLITS": "interconnect_flits",
        "MACS": "mac_ops",
        "STALLS": "stall_cycles",
    }
    assert int(pkg["ACT1_SIZE"]) == spec.size
    for suffix, field_name in names.items():
        assert int(pkg[f"ACT_OFF_{suffix}"]) == spec.field(field_name).offset, suffix
    assert set(names.values()) == {f.name for f in spec.fields}  # every field is covered
    assert int(pkg["ACT1_MAGIC"].split("'h")[1].replace("_", ""), 16) == int.from_bytes(spec.magic, "big")


def _receipt(sim: CxxrtlSimulator) -> tuple[bytes, bytes]:
    body = bytearray()
    for addr in range(SCHEMA.message("ACT1").size):
        sim.poke("rcpt_raddr", addr)
        sim.step()
        body.append(sim.peek("rcpt_rdata"))
    return bytes(body), sim.peek("rcpt_tag").to_bytes(32, "big")


def test_act1_receipts_are_bit_exact_and_verify(node_library: Path) -> None:
    head = [TileInputs(rst_n=False), *warmup(Profile.CAPABILITIES_RND, 3)]
    rows = head + window(Profile.CAPABILITIES_RND, 3, 1_000)
    request_at = (len(head), len(rows))  # the receipt MAC takes ~780 cycles: requests 1,000 cycles apart
    rows += [TileInputs()] * 900
    model = TileModel()
    got: list[tuple[bytes, bytes]] = []
    snapshots: list[tuple[int, ...]] = []
    with CxxrtlSimulator(node_library) as sim:
        sim.poke("chip_id_i", int.from_bytes(CHIP, "big"))
        sim.poke("authorization_id", 77)
        for c, i in enumerate(rows):
            _poke(sim, i)
            sim.poke("key_open", int(c == 1))
            sim.poke("key_we", int(c == 1))
            sim.poke("key_wdata", int.from_bytes(K_TEL, "big"))
            sim.poke("rcpt_req", int(c in request_at))
            if c in request_at:
                assert not sim.peek("rcpt_busy")
                snapshots.append(tuple(model.counters))  # the counters the receipt unit sees in this cycle
            sim.tick()
            model.step(i)
            if sim.peek("rcpt_done"):
                assert sim.peek("rcpt_valid")
                got.append(_receipt(sim))
    assert len(got) == 2
    parsed = []
    for seq, ((body, tag), counters) in enumerate(zip(got, snapshots, strict=True), start=1):
        expected = receipt.ActivityReceipt(CHIP, 77, seq, 4, dict(zip(COUNTERS, counters, strict=True)))
        assert body == expected.body()
        assert tag == receipt.tag(body, K_TEL)
        parsed.append(receipt.verify(body, tag, K_TEL))
        flipped = bytearray(body)
        flipped[60] ^= 0x01
        with pytest.raises(receipt.ReceiptError, match="does not verify"):
            receipt.verify(bytes(flipped), tag, K_TEL)
    d = receipt.delta(parsed[0], parsed[1])
    assert d["total_cycles"] == request_at[1] - request_at[0]
    assert d == {n: b - a for n, a, b in zip(COUNTERS, snapshots[0], snapshots[1], strict=True)}
    with pytest.raises(receipt.ReceiptError, match="sequence"):
        receipt.delta(parsed[1], parsed[0])
    other_chip = receipt.ActivityReceipt(b"\x01" * 32, 77, 3, 4, parsed[1].counters)
    with pytest.raises(receipt.ReceiptError, match="different chips"):
        receipt.delta(parsed[0], other_chip)
    other_lease = receipt.ActivityReceipt(CHIP, 78, 2, 4, parsed[1].counters)
    with pytest.raises(receipt.ReceiptError, match="different authorizations"):
        receipt.delta(parsed[0], other_lease)
    gap = receipt.ActivityReceipt(CHIP, 77, 3, 4, parsed[1].counters)  # receipt 2 withheld
    with pytest.raises(receipt.ReceiptError, match="not consecutive"):
        receipt.delta(parsed[0], gap)
    lower = dict(parsed[0].counters, mac_ops=parsed[0].counters["mac_ops"] - 1)
    with pytest.raises(receipt.ReceiptError, match="decreased"):
        receipt.delta(parsed[0], receipt.ActivityReceipt(CHIP, 77, 2, 4, lower))


def test_receipt_verification_enforces_the_schema_constraints() -> None:
    base = dict.fromkeys(COUNTERS, 0)
    for counters, match in (
        ({**base, "total_cycles": 10, "active_cycles": 8, "stall_cycles": 3}, "exceed total"),
        ({**base, "total_cycles": 10, "active_cycles": 2, "sram_reads": 3}, "more reads"),
        ({**base, "total_cycles": 10, "active_cycles": 2, "mac_ops": 9}, "more MAC operations"),
    ):
        body = receipt.ActivityReceipt(CHIP, 1, 1, 4, counters).body()
        with pytest.raises(receipt.ReceiptError, match=match):
            receipt.verify(body, receipt.tag(body, K_TEL), K_TEL)


def test_twin_counts_every_operation_class() -> None:
    model = TileModel()
    ops = [Op.LDW, Op.MAC, Op.MACI, Op.ST, Op.UPD, Op.SEND, Op.RECV]
    for op in ops:
        model.step(TileInputs(op_valid=True, op_code=int(op), op_addr=3, fo_ready=True, fi_valid=True))
    c = dict(zip(COUNTERS, model.counters, strict=True))
    assert c == {
        "total_cycles": 7,
        "active_cycles": 7,
        "whole_chip_idle_cycles": 0,
        "sram_reads": 3,
        "sram_writes": 3,
        "interconnect_flits": 2,
        "mac_ops": 8,
        "stall_cycles": 0,
    }
