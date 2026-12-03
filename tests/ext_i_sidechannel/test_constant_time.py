"""Checklist item #29: constant-time crypto and side-channel warden check (ARCHITECTURE.md §21.2).

* **Structural.** Every comparison of a secret-derived value in the firmware (MAC tags, digests, nonces,
  measurements, PUF check values) goes through ``crypto::ct_eq`` (``subtle``), never ``==`` / ``!=``. The
  zk_vcad prover uses no variable-time group arithmetic: ``vartime_*`` appears only in verification, which
  handles public data; and its range prover never branches on a secret bit (source level: both candidates of
  every bit-dependent value are computed and one taken with ``subtle``'s constant-time select).
* **RTL cycle invariance.** The cycle-lease gate's verdict on an ACG1 message comes after exactly the same
  number of cycles, with the same ``ls_ready`` handshake in every cycle, whether the message is valid, its tag
  is wrong in the first or the last byte, or its chip ID is wrong in the first or the last byte.
* **Compiled PUF decoder.** In the release build (x86-64 assembly) ``puf::decode`` and ``puf::encode`` have
  one conditional jump each, the loop exit on the public bit position: the masked majority select is not
  compiled back into a branch on the secret vote count, as LLVM had done before the bits travelled as
  ``subtle::Choice``.
* **Noise-bounded microbenchmark** ``[CALIBRATED_SIMULATION_ONLY]``. ``ct-bench`` (dudect-style Welch t on
  randomly interleaved classes, slowest 10 % cropped): ``ct_eq`` on equal versus first-byte-different
  buffers, and ``puf::reconstruct`` on a fixed versus random enrolled seeds, stay below |t| = 10, while an
  early-exit comparison and a reconstruction whose decoder branches on each vote, measured the same way,
  exceed it - the positive controls that the method sees such a leak on this host. The timings come from this
  Windows / WSL2-class machine, with its scheduler and VM jitter, not from the target secure processor.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from hwgov.annexc.lease import Lease, gate_message
from hwgov.annexc.schema import KeyProfile
from hwgov.sim import CxxrtlSimulator
from hwgov.sim.toolchain import repo_root
from tests.ext_a_cycle_auth.gate_driver import GateDriver
from tests.ext_a_cycle_auth.test_rtl_cycle_auth import CHIP, K_GATE, NOT_AFTER, _gate, gate_library

__all__ = ["gate_library"]  # the fixture is shared with the Extension A suite

SECRET = re.compile(r"(?i)(tag|mac\b|hmac|digest|secret|nonce|measurement|check_value|puf)")
ALLOWED = re.compile(r"(?i)\.len\(\)|chip_id|key_profile|threshold|is_empty")
COMPARE = re.compile(r"(?<![<>=!])(==|!=)(?!=)")


def _code(line: str) -> str:
    return line.split("//", 1)[0]


def test_firmware_compares_secret_values_only_in_constant_time() -> None:
    src = repo_root() / "firmware" / "flexheg" / "src"
    offenders = [
        f"{path.relative_to(src)}:{n}: {line.strip()}"
        for path in sorted(src.rglob("*.rs"))
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if COMPARE.search(_code(line)) and SECRET.search(_code(line)) and not ALLOWED.search(_code(line))
    ]
    assert offenders == []
    crypto = (src / "crypto.rs").read_text(encoding="utf-8")
    assert "use subtle::ConstantTimeEq;" in crypto
    assert "a.len() == b.len() && bool::from(a.ct_eq(b))" in crypto  # only the public length short-circuits
    uses = sum(p.read_text(encoding="utf-8").count("ct_eq(") for p in src.rglob("*.rs"))
    assert uses >= 8


def test_zk_prover_uses_no_variable_time_group_arithmetic() -> None:
    src = repo_root() / "tools" / "zk_vcad" / "src"
    function = re.compile(r"^\s*(?:pub(?:\(crate\))? )?fn (\w+)")
    seen = 0
    for path in sorted(src.rglob("*.rs")):
        current = ""
        for line in path.read_text(encoding="utf-8").splitlines():
            if m := function.match(line):
                current = m.group(1)
            if "vartime" in _code(line) and "use " not in line:
                seen += 1
                assert current.startswith("verify"), f"{path.name}: vartime arithmetic in {current}()"
    assert seen >= 3


def test_zk_range_prover_never_branches_on_a_secret_bit() -> None:
    """Source level: in ``prove_range`` the bit travels as a ``subtle::Choice``, every bit-dependent point and
    scalar (the simulated branch's target, R0 / R1, c0, s0, s1) is computed for both bits and taken with a
    constant-time select, and no ``if`` / ``match`` mentions a bit. The compiled prover is not timed here."""
    sigma = (repo_root() / "tools" / "zk_vcad" / "src" / "sigma.rs").read_text(encoding="utf-8")
    body = sigma.split("pub fn prove_range(", 1)[1].split("\npub fn ", 1)[0]
    code = [_code(line) for line in body.splitlines()]
    assert [c for c in code if re.search(r"\b(if|match)\b.*\bbit\b", c)] == []
    assert sum(c.count("::conditional_select(") for c in code) == 6
    assert "bit: Choice" in sigma and "Choice::from(" in body


def _verdict_timing(drv: GateDriver, message: bytes) -> tuple[list[int], int, bool]:
    """Stream ``message``; the ls_ready trace and the number of cycles until the verdict strobe."""
    sim = drv.sim
    drv.strobes.clear()
    trace, index, cycles = [], 0, 0
    while index < len(message):
        sim.poke("ls_valid", 1)
        sim.poke("ls_byte", message[index])
        sim.poke("ls_last", int(index == len(message) - 1))
        sim.step()
        ready = int(sim.peek("ls_ready"))
        trace.append(ready)
        drv.tick()
        cycles += 1
        index += ready
    sim.poke("ls_valid", 0)
    sim.poke("ls_last", 0)
    for _ in range(2_000):
        if drv.strobes:
            return trace, cycles, drv.strobes[-1][0] == "accept"
        drv.tick()
        cycles += 1
    raise TimeoutError("no verdict")


def _flip(data: bytes, index: int) -> bytes:
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


def _lease(auth_id: int, chip: bytes = CHIP) -> bytes:
    body = Lease.annex_c(chip, auth_id, 25, KeyProfile.INTERNATIONAL_AGENCY, not_after=NOT_AFTER).body()
    return gate_message(body, K_GATE)


@pytest.mark.rtl
def test_gate_verdict_latency_does_not_depend_on_where_a_tag_or_id_differs(gate_library: Path) -> None:
    cases = {
        "valid": _lease(90),
        "tag byte 0 wrong": _flip(_lease(91), -32),
        "tag byte 31 wrong": _flip(_lease(92), -1),
        "chip ID byte 0 wrong": _lease(93, _flip(CHIP, 0)),
        "chip ID byte 31 wrong": _lease(94, _flip(CHIP, 31)),
    }
    timings = {}
    for name, message in cases.items():
        with CxxrtlSimulator(gate_library) as sim:
            timings[name] = _verdict_timing(_gate(sim), message)
    assert timings["valid"][2] and not any(t[2] for n, t in timings.items() if n != "valid")
    reference = timings["valid"]
    for name, (trace, cycles, _) in timings.items():
        assert cycles == reference[1], f"{name}: verdict after {cycles} cycles, valid after {reference[1]}"
        assert trace == reference[0], f"{name}: the stream handshake differs"


def _cargo() -> str:
    cargo = shutil.which("cargo")
    if cargo is None:
        pytest.fail("cargo not found")
    return cargo


# x86-64 conditional jumps (every j<cc>; jmp is unconditional).
CONDITIONAL_JUMP = re.compile(r"^j(?!mp\b)[a-z]+\s")
# The loop bounds a decoder may count to: the seed bits (256) or the response bits (256 x 11).
LOOP_BOUNDS = {"256", "2816"}


def _firmware_asm() -> str:
    """The x86-64 assembly (Intel syntax) of the firmware library's release build."""
    crate = repo_root() / "firmware" / "flexheg"
    target = repo_root() / "build" / "ct_asm"
    emit = ["--emit", "asm", "-C", "llvm-args=-x86-asm-syntax=intel"]
    proc = subprocess.run(
        [_cargo(), "rustc", "--release", "--quiet", "--lib", "--target-dir", str(target), "--", *emit],
        cwd=crate,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    files = sorted(target.rglob("flexheg_fw-*.s"), key=lambda p: p.stat().st_mtime)
    assert files, "no assembly emitted"
    return files[-1].read_text(encoding="utf-8")


def _instructions(asm: str, function: str) -> list[str]:
    """The instructions of ``flexheg_fw::puf::<function>`` (v0 symbol mangling), without labels and
    directives."""
    lines = asm.splitlines()
    label = re.compile(rf"^_R\w*_10flexheg_fw3puf{len(function)}{function}:$")
    start = next(i for i, line in enumerate(lines) if label.match(line))
    end = next(i for i in range(start, len(lines)) if re.match(r"^\s*\.(seh|cfi)_endproc\b", lines[i]))
    body = (line.strip() for line in lines[start + 1 : end])
    return [line for line in body if line and not line.startswith(".") and not line.endswith(":")]


@pytest.mark.firmware
def test_compiled_puf_decoder_branches_only_on_its_loop_counter() -> None:
    asm = _firmware_asm()
    for function in ("decode", "encode"):
        code = _instructions(asm, function)
        jumps = [i for i, instruction in enumerate(code) if CONDITIONAL_JUMP.match(instruction)]
        assert len(jumps) == 1, f"{function}: {[code[i - 1] + ' / ' + code[i] for i in jumps]}"
        before = code[jumps[0] - 1]
        compare = re.fullmatch(r"cmp\s+\w+,\s*(\d+)", before)
        assert compare is not None, f"{function}: the jump follows {before!r}, not a loop-counter compare"
        assert compare.group(1) in LOOP_BOUNDS, f"{function}: {before!r} is not a loop bound"


def _ct_bench() -> Path:
    cargo = _cargo()
    crate = repo_root() / "firmware" / "flexheg"
    proc = subprocess.run(
        [cargo, "build", "--release", "--quiet", "--bin", "ct-bench"],
        cwd=crate,
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ},
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    exe = crate / "target" / "release" / ("ct-bench.exe" if sys.platform == "win32" else "ct-bench")
    assert exe.is_file()
    return exe


def _t_values(exe: Path, *args: int) -> dict[str, float]:
    proc = subprocess.run(
        [str(exe), *map(str, args)], capture_output=True, text=True, check=False, timeout=600
    )
    assert proc.returncode == 0, proc.stderr
    return {
        m.group(1): float(m.group(2)) for m in re.finditer(r"CTBENCH (\w+) .*? t=(-?[\d.]+)", proc.stdout)
    }


@pytest.mark.firmware
def test_ct_eq_timing_is_noise_bounded_and_the_early_exit_control_is_not() -> None:
    exe = _ct_bench()
    big = _t_values(exe, 4096, 20_000, 1, 29)
    assert abs(big["ct_eq"]) < 10, big
    assert abs(big["early_exit"]) > 10, big  # the method detects a real leak on this host
    tag = _t_values(exe, 32, 20_000, 64, 29)
    assert abs(tag["ct_eq"]) < 10, tag


@pytest.mark.firmware
def test_puf_reconstruction_timing_is_noise_bounded_and_the_branchy_control_is_not() -> None:
    exe = _ct_bench()
    for seed in (31, 37):
        t = _t_values(exe, 32, 20_000, 64, seed)
        assert abs(t["puf_reconstruct"]) < 10, t
        assert abs(t["puf_branchy_control"]) > 10, t  # the method detects a branch per secret bit
