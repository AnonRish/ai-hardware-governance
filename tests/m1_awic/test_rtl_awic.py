"""AWIC RTL co-simulation: functional equivalence with the golden model + adversarial negatives.

Adversarial checklist items exercised here (see VERIFICATION_REPORT.md):
  #1 arbitrary operand injection / GEMM command  -> rejected opcodes, no state change
  #2 single-bit weight tamper                     -> hash mismatch, wipe, absorbing lock
  #6 classifier-signature-gate bypass             -> pipeline stays stalled, no tokens emitted
"""

from __future__ import annotations

import random
from collections.abc import Iterator
from pathlib import Path

import pytest

from hwgov.awic.model import AwicGoldenModel, WeightImage
from hwgov.awic.weights import load_reference
from hwgov.eda.manifest import rtl_top
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model
from tests.m1_awic.awic_driver import (
    G_IDLE,
    OP_ERASE,
    OP_LOAD_WEIGHTS,
    OP_RUN,
    WA_EMPTY,
    WA_LOCKED,
    WA_READY,
    AwicDriver,
    batch_tag,
)
from tests.rtl_drivers import stream_bytes

pytestmark = pytest.mark.rtl

SESSION_KEY = bytes.fromhex("8f" * 4 + "1c" * 4 + "a5" * 8 + "3e" * 16)


@pytest.fixture(scope="module")
def reference() -> WeightImage:
    return load_reference()


@pytest.fixture(scope="module")
def awic_library() -> Path:
    return build_cxxrtl_model("awic_top", rtl_top("awic_top").paths())


@pytest.fixture(scope="module")
def awic_dft_library() -> Path:
    top = rtl_top("awic_top", ("AWIC_DFT_BUILD",))
    return build_cxxrtl_model("awic_top", top.paths(), defines=top.defines)


@pytest.fixture
def chip(awic_library: Path) -> Iterator[AwicDriver]:
    with CxxrtlSimulator(awic_library) as sim:
        driver = AwicDriver(sim, SESSION_KEY)
        driver.reset()
        yield driver


@pytest.fixture
def ready_chip(chip: AwicDriver, reference: WeightImage) -> AwicDriver:
    assert chip.load_weights(reference.to_bytes()) == WA_READY
    return chip


def test_reset_state(chip: AwicDriver) -> None:
    assert chip.wa_state() == WA_EMPTY
    assert chip.gate_state() == G_IDLE
    assert not chip.locked()
    assert chip.sim.peek("batch_ctr") == 0


def test_authentic_weights_unlock(ready_chip: AwicDriver) -> None:
    assert ready_chip.wa_state() == WA_READY
    assert not ready_chip.locked()


def test_inference_matches_golden_model(ready_chip: AwicDriver, reference: WeightImage) -> None:
    golden = AwicGoldenModel(reference)
    rng = random.Random(2026)
    prompts = [[0], [1, 2, 3], [15, 0, 15], [3, 1, 4, 1, 5, 9, 2, 6], [5, 5, 5, 5], [7, 14]]
    prompts += [[rng.randrange(16) for _ in range(rng.randint(1, 8))] for _ in range(14)]
    for index, prompt in enumerate(prompts):
        result = ready_chip.run_batch(prompt)
        assert result.granted and not result.auth_fail, prompt
        assert result.tokens == golden.run(prompt), f"prompt {prompt}"
        assert ready_chip.sim.peek("batch_ctr") == index + 1


@pytest.mark.parametrize("bit", [0, 7, 3000, 6655])
def test_single_bit_weight_tamper_locks_core(chip: AwicDriver, reference: WeightImage, bit: int) -> None:
    """Adversarial #2: flipping one bit anywhere in the image fails authentication and locks."""
    image = bytearray(reference.to_bytes())
    image[bit // 8] ^= 1 << (bit % 8)
    assert chip.load_weights(bytes(image)) == WA_LOCKED
    assert chip.locked()
    # Locked is absorbing: RUN and LOAD are rejected, even with the authentic image.
    assert chip.command(OP_RUN)
    assert chip.command(OP_LOAD_WEIGHTS)
    assert chip.wa_state() == WA_LOCKED
    result = chip.run_batch([1, 2, 3])
    assert not result.granted and result.tokens == []
    # The wipe left the on-chip store all-zero (white-box check through the simulator).
    assert all(chip.sim.peek("u_wmem mem", i) == 0 for i in range(0, 832, 37))


@pytest.mark.parametrize("delta", [-1, +1])
def test_wrong_length_image_locks(chip: AwicDriver, reference: WeightImage, delta: int) -> None:
    image = reference.to_bytes()
    image = image[:-1] if delta < 0 else image + b"\x00"
    assert chip.load_weights(image) == WA_LOCKED


def test_power_on_reset_allows_reload_after_lock(chip: AwicDriver, reference: WeightImage) -> None:
    bad = bytearray(reference.to_bytes())
    bad[100] ^= 0x10
    assert chip.load_weights(bytes(bad)) == WA_LOCKED
    chip.reset()
    assert chip.load_weights(reference.to_bytes()) == WA_READY


def test_run_without_weights_is_rejected(chip: AwicDriver) -> None:
    assert chip.command(OP_RUN)
    assert chip.gate_state() == G_IDLE


def test_bad_tag_stalls_pipeline(ready_chip: AwicDriver) -> None:
    """Adversarial #6: a forged/absent classifier authorization never lets the pipeline run."""
    result = ready_chip.run_batch([1, 2, 3], tag=bytes(32))
    assert result.auth_fail and not result.granted and result.tokens == []
    assert ready_chip.sim.peek("batch_ctr") == 0


def test_ticket_under_wrong_key_rejected(ready_chip: AwicDriver) -> None:
    forged = batch_tag(b"\x00" * 32, 0, [4, 4])
    result = ready_chip.run_batch([4, 4], tag=forged)
    assert result.auth_fail and result.tokens == []


def test_ticket_is_bound_to_prompt(ready_chip: AwicDriver) -> None:
    tag_for_other_prompt = batch_tag(SESSION_KEY, 0, [1, 2, 3])
    result = ready_chip.run_batch([1, 2, 4], tag=tag_for_other_prompt)
    assert result.auth_fail and result.tokens == []


def test_replayed_ticket_rejected(ready_chip: AwicDriver, reference: WeightImage) -> None:
    prompt = [9, 8, 7]
    first = ready_chip.run_batch(prompt)
    assert first.granted and first.tokens == AwicGoldenModel(reference).run(prompt)
    replay = ready_chip.run_batch(prompt, ctr=0, tag=batch_tag(SESSION_KEY, 0, prompt))
    assert replay.auth_fail and not replay.granted and replay.tokens == []
    # Skipping ahead is rejected too: counters must match exactly.
    skip = ready_chip.run_batch(prompt, ctr=5, tag=batch_tag(SESSION_KEY, 5, prompt))
    assert skip.auth_fail and skip.tokens == []
    assert ready_chip.sim.peek("batch_ctr") == 1


def test_prompt_longer_than_context_rejected(ready_chip: AwicDriver) -> None:
    sim = ready_chip.sim
    assert not ready_chip.command(OP_RUN)
    sim.poke("tk_valid", 1)
    sim.poke("tk_ctr", 0)
    sim.poke("tk_tag", 0)
    sim.tick()
    sim.poke("tk_valid", 0)
    # Eight tokens without an end marker: the ninth would overflow the context, so the gate must
    # reject the batch at the eighth and stop accepting tokens.
    failed = False
    for _ in range(8):
        sim.poke("pr_valid", 1)
        sim.poke("pr_token", 1)
        sim.poke("pr_last", 0)
        sim.tick()
        failed |= sim.peek("auth_fail") == 1
    sim.poke("pr_valid", 0)
    sim.tick()
    assert failed
    assert ready_chip.gate_state() == G_IDLE
    assert sim.peek("pr_ready") == 0
    assert sim.peek("batch_ctr") == 0


def test_illegal_opcodes_rejected_without_side_effects(ready_chip: AwicDriver) -> None:
    """Adversarial #1: no opcode other than LOAD/RUN/ERASE has any effect (incl. a 'GEMM' opcode)."""
    before = ready_chip.status()
    illegal = [op for op in range(16) if op not in (OP_LOAD_WEIGHTS, OP_RUN, OP_ERASE)]
    for op in illegal:
        assert ready_chip.command(op), f"opcode {op:#x} was not rejected"
        assert ready_chip.status() == before
    assert ready_chip.sim.peek("illegal_cmd_count") == len(illegal)


def test_illegal_counter_saturates(chip: AwicDriver) -> None:
    for _ in range(300):
        chip.command(0xA)
    assert chip.sim.peek("illegal_cmd_count") == 0xFF


def test_erase_aborts_running_batch(ready_chip: AwicDriver, reference: WeightImage) -> None:
    sim = ready_chip.sim
    prompt = [2, 3]
    assert not ready_chip.command(OP_RUN)
    sim.poke("tk_valid", 1)
    sim.poke("tk_ctr", 0)
    sim.poke("tk_tag", int.from_bytes(batch_tag(SESSION_KEY, 0, prompt), "big"))
    sim.tick()
    sim.poke("tk_valid", 0)
    stream_bytes(sim, prompt, valid="pr_valid", payload="pr_token", last="pr_last", ready="pr_ready")
    for _ in range(3000):
        if ready_chip.core_busy():
            break
        sim.tick()
    assert ready_chip.core_busy()
    assert not ready_chip.command(OP_ERASE)
    seen = 0
    for _ in range(20_000):
        seen += sim.peek("out_valid")
        sim.tick()
    assert seen == 0
    assert not ready_chip.core_busy() and ready_chip.gate_state() == G_IDLE
    # The counter advanced (the batch was granted), and the chip keeps working afterwards.
    assert sim.peek("batch_ctr") == 1
    follow_up = ready_chip.run_batch(prompt)
    assert follow_up.tokens == AwicGoldenModel(reference).run(prompt)


def test_out_token_is_zero_unless_valid(ready_chip: AwicDriver) -> None:
    sim = ready_chip.sim
    prompt = [6, 1]
    assert not ready_chip.command(OP_RUN)
    sim.poke("tk_valid", 1)
    sim.poke("tk_ctr", 0)
    sim.poke("tk_tag", int.from_bytes(batch_tag(SESSION_KEY, 0, prompt), "big"))
    sim.tick()
    sim.poke("tk_valid", 0)
    stream_bytes(sim, prompt, valid="pr_valid", payload="pr_token", last="pr_last", ready="pr_ready")
    for _ in range(12_000):
        if not sim.peek("out_valid"):
            assert sim.peek("out_token") == 0
        sim.tick()


def test_dft_test_mode_wipes_and_locks(awic_dft_library: Path, reference: WeightImage) -> None:
    with CxxrtlSimulator(awic_dft_library) as sim:
        chip = AwicDriver(sim, SESSION_KEY)
        chip.reset()
        assert chip.load_weights(reference.to_bytes()) == WA_READY
        sim.poke("test_mode", 1)
        sim.tick()
        sim.poke("test_mode", 0)
        for _ in range(2000):
            if chip.wa_state() == WA_LOCKED:
                break
            sim.tick()
        assert chip.wa_state() == WA_LOCKED
        assert all(sim.peek("u_wmem mem", i) == 0 for i in range(832))
        assert chip.run_batch([1]).tokens == []


def test_production_build_has_no_test_port(chip: AwicDriver) -> None:
    with pytest.raises(KeyError):
        chip.sim.peek("test_mode")
