"""RTL co-simulation of the confidential network logger (CXXRTL, real SHA-256) against its twin.

Contract LOG.* (specs/gov_contracts.json): a frame leaves only after its record {sequence, length,
SHA-256(frame)} was accepted by the auditor-held log; the released bytes are exactly the logged frame; tamper
and a partial reset release nothing that was not logged in the current epoch; oversize frames are dropped and
alarmed; the log port never carries payload.
"""

from __future__ import annotations

import dataclasses
import hashlib
import random
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from hwgov.compose.logger_model import ConfNetLoggerModel, LogInputs, LogOutputs, LogState
from hwgov.eda.manifest import rtl_top
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model

pytestmark = pytest.mark.rtl

MAXLEN = 16


@pytest.fixture(scope="module")
def log_library() -> Path:
    return build_cxxrtl_model(
        "conf_net_logger", rtl_top("conf_net_logger").paths(), parameters={"MAXLEN": MAXLEN}
    )


SHA_ABSORB, SHA_COMPRESS, SHA_PAD = 1, 2, 3  # sha256_stream state encoding


def hasher_handshake(sim: CxxrtlSimulator) -> dict[str, bool]:
    """The hasher's in_ready / busy / done, derived from its registers. (Its combinational output wires may be
    CXXRTL outlines, whose stored value is only refreshed on demand, so they are not peeked directly.)"""
    state = sim.peek("u_hash state_q")
    return {
        "h_ready": state == SHA_ABSORB,
        "h_busy": state in (SHA_ABSORB, SHA_COMPRESS, SHA_PAD),
        "h_done": bool(sim.peek("u_hash done_q")),
    }


@dataclass
class Observed:
    records: list[tuple[int, int, bytes]] = field(default_factory=list)  # (seq, len, digest)
    egress: list[bytes] = field(default_factory=list)
    current: bytearray = field(default_factory=bytearray)
    record_before_release: list[bool] = field(default_factory=list)


class Logger:
    def __init__(self, sim: CxxrtlSimulator) -> None:
        self.sim = sim
        self.model = ConfNetLoggerModel(MAXLEN)
        self.seen = Observed()
        self.cycle = 0

    def cycle_with(self, i: LogInputs) -> LogOutputs:
        sim = self.sim
        for name, value in (
            ("rst_n", i.rst_n),
            ("clk_en", i.clk_en),
            ("tamper_fused", i.tamper_fused),
            ("net_en", i.net_en),
            ("tx_valid", i.tx_valid),
            ("tx_byte", i.tx_byte),
            ("tx_last", i.tx_last),
            ("log_ready", i.log_ready),
            ("eg_ready", i.eg_ready),
        ):
            sim.poke(name, int(value))
        sim.step()
        # The twin takes the RTL hasher's handshake as an input (the hasher is verified on its own).
        i = dataclasses.replace(i, **hasher_handshake(sim))
        want = self.model.outputs(i)
        if i.rst_n:
            got = (
                sim.peek("tx_ready"),
                sim.peek("log_valid"),
                sim.peek("log_seq"),
                sim.peek("log_len"),
                sim.peek("log_digest"),
                sim.peek("eg_valid"),
                sim.peek("eg_byte"),
                sim.peek("eg_last"),
                sim.peek("frames_logged"),
                sim.peek("frames_released"),
                sim.peek("oversize_alarm"),
                sim.peek("state_o"),
            )
            expected = (
                int(want.tx_ready),
                int(want.log_valid),
                want.log_seq,
                want.log_len,
                want.log_digest,
                int(want.eg_valid),
                want.eg_byte,
                int(want.eg_last),
                want.frames_logged,
                want.frames_released,
                int(want.oversize_alarm),
                int(want.state),
            )
            assert got == expected, f"cycle {self.cycle}: rtl {got} != twin {expected}"
            if want.log_valid and i.log_ready:
                self.seen.records.append((want.log_seq, want.log_len, want.log_digest.to_bytes(32, "big")))
            if want.eg_valid and i.eg_ready:
                if not self.seen.current:
                    self.seen.record_before_release.append(len(self.seen.records) > len(self.seen.egress))
                self.seen.current.append(want.eg_byte)
                if want.eg_last:
                    self.seen.egress.append(bytes(self.seen.current))
                    self.seen.current.clear()
        sim.tick()
        self.model.step(i)
        self.cycle += 1
        return want

    def reset(self) -> None:
        self.cycle_with(LogInputs(rst_n=False))
        self.cycle_with(LogInputs(rst_n=False))
        self.seen.current.clear()

    def send(self, frame: bytes, *, net_en: bool = True, tamper_at: int | None = None) -> None:
        """Offer the frame byte by byte (holding each until taken), then let it be logged and released."""
        if self.offer(frame, tamper_at=tamper_at):
            for _ in range(300):
                self.cycle_with(LogInputs(net_en=net_en, log_ready=True, eg_ready=True))
                if self.model.state == LogState.IDLE:
                    return

    def offer(self, frame: bytes, *, tamper_at: int | None = None) -> bool:
        """Present the frame's bytes, each until the logger takes it; False if the logger halted."""
        k = 0
        for guard in range(50 * len(frame) + 50):
            tamper = tamper_at is not None and guard >= tamper_at
            out = self.cycle_with(
                LogInputs(tx_valid=True, tx_byte=frame[k], tx_last=k == len(frame) - 1, tamper_fused=tamper)
            )
            if self.model.state == LogState.HALT:
                return False
            if out.tx_ready:
                k += 1
                if k == len(frame):
                    return True
        raise TimeoutError("frame never taken")


@pytest.fixture
def logger(log_library: Path) -> Iterator[Logger]:
    with CxxrtlSimulator(log_library) as sim:
        drv = Logger(sim)
        drv.reset()
        yield drv


def test_every_frame_is_logged_with_its_sha256_before_a_byte_leaves(logger: Logger) -> None:
    frames = [b"x", b"hello, auditor", bytes(range(MAXLEN))]
    for frame in frames:
        logger.send(frame)
    assert logger.seen.egress == frames
    assert [r[1] for r in logger.seen.records] == [len(f) for f in frames]
    assert [r[2] for r in logger.seen.records] == [hashlib.sha256(f).digest() for f in frames]
    assert [r[0] for r in logger.seen.records] == [0, 1, 2]
    assert all(logger.seen.record_before_release)


def test_egress_waits_for_the_log_and_for_net_en(logger: Logger) -> None:
    frame = b"held"
    assert logger.offer(frame)
    for _ in range(200):  # log_ready withheld: nothing leaves
        logger.cycle_with(LogInputs(net_en=True, eg_ready=True))
        assert not logger.model.outputs(LogInputs(net_en=True)).eg_valid or logger.model.state == LogState.TX
    assert logger.seen.egress == [] and logger.model.state == LogState.LOG
    for _ in range(5):  # logged, but egress disabled: held
        logger.cycle_with(LogInputs(log_ready=True, eg_ready=True))
    assert logger.seen.egress == [] and logger.model.logged == 1
    for _ in range(10):
        logger.cycle_with(LogInputs(net_en=True, eg_ready=True))
    assert logger.seen.egress == [frame]


def test_oversize_frame_is_dropped_and_alarmed(logger: Logger) -> None:
    logger.send(bytes(MAXLEN + 3))
    assert logger.seen.egress == [] and logger.seen.records == []
    assert logger.model.alarm
    logger.send(b"next")
    assert logger.seen.egress == [b"next"]


def test_tamper_mid_frame_releases_nothing_and_clears_the_buffer(logger: Logger) -> None:
    logger.send(b"before")
    logger.send(b"secret-payload", tamper_at=6)
    for _ in range(20):
        logger.cycle_with(LogInputs(tamper_fused=True, net_en=True, log_ready=True, eg_ready=True))
    assert logger.seen.egress == [b"before"]
    assert logger.model.state == LogState.HALT and logger.model.buf == [0] * MAXLEN


def test_partial_reset_mid_frame_never_releases_the_old_bytes(logger: Logger) -> None:
    for k, b in enumerate(b"half-a-frame"):
        logger.cycle_with(LogInputs(tx_valid=True, tx_byte=b, tx_last=False))
        if k == 6:
            break
    logger.reset()
    logger.send(b"fresh")
    assert logger.seen.egress == [b"fresh"]
    assert [r[2] for r in logger.seen.records] == [hashlib.sha256(b"fresh").digest()]


@pytest.mark.parametrize("seed", [21, 22])
def test_randomized_lockstep_matches_twin(log_library: Path, seed: int) -> None:
    rng = random.Random(seed)
    with CxxrtlSimulator(log_library) as sim:
        drv = Logger(sim)
        drv.reset()
        tampered = False
        for cycle in range(4_000):
            tampered = tampered or (seed == 22 and cycle > 3_500 and rng.random() < 0.01)
            drv.cycle_with(
                LogInputs(
                    rst_n=rng.random() > 0.003,
                    clk_en=rng.random() > 0.1,
                    tamper_fused=tampered,
                    net_en=rng.random() < 0.8,
                    tx_valid=rng.random() < 0.6,
                    tx_byte=rng.getrandbits(8),
                    tx_last=rng.random() < 0.15,
                    log_ready=rng.random() < 0.5,
                    eg_ready=rng.random() < 0.7,
                )
            )
        assert drv.model.released <= drv.model.logged <= drv.model.released + 1
