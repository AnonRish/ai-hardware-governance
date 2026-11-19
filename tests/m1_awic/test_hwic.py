"""HWIC / MSIC generator: determinism, hardwired-weight structure, and RTL equivalence."""

from __future__ import annotations

import json
import random
from collections.abc import Iterator
from pathlib import Path

import pytest

from hwgov.awic.model import AwicGoldenModel, WeightImage
from hwgov.awic.weights import load_reference
from hwgov.eda.manifest import rtl_top
from hwgov.msic.generator import GENERATOR_VERSION, PROJECTIONS, TABLES, generate_hwic, write_files
from hwgov.sim import CxxrtlSimulator, Toolchain, build_cxxrtl_model, repo_root
from tests.m1_awic.awic_driver import OP_RUN, AwicDriver

SESSION_KEY = bytes(range(100, 132))


@pytest.fixture(scope="module")
def reference() -> WeightImage:
    return load_reference()


def test_generation_is_deterministic_and_committed(reference: WeightImage, tmp_path: Path) -> None:
    first = generate_hwic(reference)
    second = generate_hwic(reference)
    assert [(f.name, f.text) for f in first] == [(f.name, f.text) for f in second]
    write_files(first, tmp_path)
    committed = repo_root() / "rtl" / "hwic"
    for generated in first:
        assert (tmp_path / generated.name).read_bytes() == (committed / generated.name).read_bytes(), (
            generated.name
        )
    manifest = json.loads((committed / "hwic_manifest.json").read_text(encoding="ascii"))
    assert manifest["weights_sha256"] == reference.digest().hex()
    assert manifest["generator_version"] == GENERATOR_VERSION
    for generated in first[:-1]:
        assert manifest["files"][generated.name] == generated.sha256


def test_generated_text_has_no_nondeterministic_content(reference: WeightImage) -> None:
    for generated in generate_hwic(reference):
        text = generated.text
        assert "\\" not in text and "C:" not in text  # no host paths
        assert "20" + "26-" not in text  # no dates


def test_weight_rom_has_no_write_port_or_weight_storage() -> None:
    """Structural: the ROM synthesizes to logic + one output register; no writable memory exists."""
    rom = repo_root() / "rtl" / "hwic" / "hwic_weight_rom.sv"
    work = repo_root() / "build" / "hwic_struct"
    script = "\n".join(
        [
            f'read_verilog -sv "{rom.as_posix()}"',
            "hierarchy -top hwic_weight_rom",
            "proc",
            "opt",
            "memory_collect",
            "write_json rtlil.json",
            "synth -top hwic_weight_rom",
            "write_json gates.json",
        ]
    )
    Toolchain.discover().run_yosys(script, work)
    rtlil = json.loads((work / "rtlil.json").read_text(encoding="utf-8"))["modules"]["hwic_weight_rom"]
    memories = [c for c in rtlil["cells"].values() if c["type"].startswith("$mem")]
    # proc_rom may turn the case table into a read-only $mem (a mask ROM): allowed, but never writable.
    assert all(int(c["parameters"]["WR_PORTS"], 2) == 0 for c in memories)
    assert not any(c["type"].startswith("$memwr") for c in rtlil["cells"].values())
    gates = json.loads((work / "gates.json").read_text(encoding="utf-8"))["modules"]["hwic_weight_rom"]
    flops = [c for c in gates["cells"].values() if "DFF" in c["type"]]
    assert len(flops) == 8  # exactly the 8-bit registered output; weights live only in logic


@pytest.mark.rtl
@pytest.mark.parametrize("matrix", PROJECTIONS)
def test_constmul_modules_compute_w_times_x(reference: WeightImage, matrix: str) -> None:
    name = f"hwic_cm_{matrix.lower()}"
    library = build_cxxrtl_model(name, rtl_top(name).paths())
    weights = reference.matrices[matrix]
    rows, cols = len(weights), len(weights[0])
    rng = random.Random(hash(matrix) & 0xFFFF)
    with CxxrtlSimulator(library) as sim:
        for _ in range(25):
            x = [rng.randint(-128, 127) for _ in range(cols)]
            sim.poke("x", sum((v & 0xFF) << (8 * j) for j, v in enumerate(x)))
            sim.step()
            packed = sim.peek("y")
            for r in range(rows):
                got = (packed >> (32 * r)) & 0xFFFFFFFF
                got = got - (1 << 32) if got >> 31 else got
                assert got == sum(w * v for w, v in zip(weights[r], x, strict=True)), (matrix, r)


@pytest.mark.rtl
@pytest.mark.parametrize("table", TABLES)
def test_lut_modules_return_rows(reference: WeightImage, table: str) -> None:
    name = f"hwic_lut_{table.lower()}"
    library = build_cxxrtl_model(name, rtl_top(name).paths())
    with CxxrtlSimulator(library) as sim:
        for idx, row in enumerate(reference.matrices[table]):
            sim.poke("idx", idx)
            sim.step()
            packed = sim.peek("row")
            got = [((packed >> (8 * j)) & 0xFF) for j in range(len(row))]
            assert [v - 256 if v > 127 else v for v in got] == list(row)


@pytest.fixture
def hwic(reference: WeightImage) -> Iterator[AwicDriver]:
    library = build_cxxrtl_model("hwic_top", rtl_top("hwic_top").paths())
    with CxxrtlSimulator(library) as sim:
        driver = AwicDriver(sim, SESSION_KEY, has_load_port=False)
        driver.reset()
        yield driver


@pytest.mark.rtl
def test_hwic_matches_golden_model(hwic: AwicDriver, reference: WeightImage) -> None:
    golden = AwicGoldenModel(reference)
    rng = random.Random(77)
    for _ in range(10):
        prompt = [rng.randrange(16) for _ in range(rng.randint(1, 8))]
        result = hwic.run_batch(prompt)
        assert result.granted and result.tokens == golden.run(prompt), prompt


@pytest.mark.rtl
def test_hwic_has_no_weight_load_path(hwic: AwicDriver) -> None:
    for port in ("wl_valid", "wl_data", "wl_last", "wl_ready"):
        with pytest.raises(KeyError):
            hwic.sim.peek(port)
    assert hwic.command(0x1)  # LOAD_WEIGHTS is an illegal opcode on a hardwired chip
    assert hwic.sim.peek("illegal_cmd_count") == 1
    assert not hwic.command(OP_RUN)


@pytest.mark.rtl
def test_hwic_still_requires_batch_authorization(hwic: AwicDriver) -> None:
    result = hwic.run_batch([1, 2], tag=bytes(32))
    assert result.auth_fail and result.tokens == []
