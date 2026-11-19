"""Cycle-accurate co-simulation of the SHA-256 / HMAC-SHA256 RTL against Python's hashlib/hmac."""

from __future__ import annotations

import hashlib
import hmac
import random
from collections.abc import Iterator
from pathlib import Path

import pytest

from hwgov.eda.manifest import rtl_top
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model
from tests.rtl_drivers import pulse, stream_bytes

pytestmark = pytest.mark.rtl


@pytest.fixture(scope="module")
def sha_library() -> Path:
    return build_cxxrtl_model("sha256_stream", rtl_top("sha256_stream").paths())


@pytest.fixture(scope="module")
def hmac_library() -> Path:
    return build_cxxrtl_model("hmac_sha256", rtl_top("hmac_sha256").paths())


@pytest.fixture
def sha(sha_library: Path) -> Iterator[CxxrtlSimulator]:
    with CxxrtlSimulator(sha_library) as sim:
        _reset(sim)
        yield sim


@pytest.fixture
def mac(hmac_library: Path) -> Iterator[CxxrtlSimulator]:
    with CxxrtlSimulator(hmac_library) as sim:
        _reset(sim)
        yield sim


def _reset(sim: CxxrtlSimulator) -> None:
    for name in ("start", "in_valid", "in_byte", "in_last", "msg_valid", "msg_byte", "msg_last", "key"):
        try:
            sim.poke(name, 0)
        except KeyError:
            continue
    sim.poke("rst_n", 0)
    sim.tick(2)
    sim.poke("rst_n", 1)
    sim.tick()


def sha_rtl(sim: CxxrtlSimulator, message: bytes) -> bytes:
    pulse(sim, "start")
    stream_bytes(sim, message, valid="in_valid", payload="in_byte", last="in_last", ready="in_ready")
    sim.wait_for("done", 1, max_cycles=5_000)
    return sim.peek("digest").to_bytes(32, "big")


def hmac_rtl(sim: CxxrtlSimulator, key: bytes, message: bytes) -> bytes:
    assert len(key) <= 32
    sim.poke("key", int.from_bytes(key.ljust(32, b"\x00"), "big"))
    pulse(sim, "start")
    stream_bytes(sim, message, valid="msg_valid", payload="msg_byte", last="msg_last", ready="msg_ready")
    sim.wait_for("done", 1, max_cycles=10_000)
    return sim.peek("tag").to_bytes(32, "big")


NIST_VECTORS = [
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
]


@pytest.mark.parametrize(("message", "expected"), NIST_VECTORS)
def test_fips180_vectors(sha: CxxrtlSimulator, message: bytes, expected: str) -> None:
    assert sha_rtl(sha, message).hex() == expected


def test_every_padding_boundary(sha: CxxrtlSimulator) -> None:
    rng = random.Random(0xA51C)
    for length in range(1, 200):
        message = bytes(rng.getrandbits(8) for _ in range(length))
        assert sha_rtl(sha, message) == hashlib.sha256(message).digest(), f"length {length}"


def test_long_message_and_restart_abort(sha: CxxrtlSimulator) -> None:
    rng = random.Random(7)
    long_message = bytes(rng.getrandbits(8) for _ in range(1500))
    assert sha_rtl(sha, long_message) == hashlib.sha256(long_message).digest()
    # Abort a message half way through: a new start must fully reset chaining state and length.
    pulse(sha, "start")
    stream_bytes(sha, b"x" * 100, valid="in_valid", payload="in_byte", last="in_last", ready="in_ready")
    assert sha_rtl(sha, b"fresh") == hashlib.sha256(b"fresh").digest()


RFC4231 = [
    (b"\x0b" * 20, b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    (
        b"Jefe",
        b"what do ya want for nothing?",
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    ),
    (b"\xaa" * 20, b"\xdd" * 50, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
    (
        bytes(range(1, 26)),
        b"\xcd" * 50,
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
    ),
]


@pytest.mark.parametrize(("key", "message", "expected"), RFC4231)
def test_rfc4231_vectors(mac: CxxrtlSimulator, key: bytes, message: bytes, expected: str) -> None:
    # Keys shorter than the 64-byte block are zero-padded by HMAC itself, so zero-extending them to
    # the core's 32-byte key width yields exactly the RFC result.
    assert hmac_rtl(mac, key, message).hex() == expected


def test_hmac_random_against_python(mac: CxxrtlSimulator) -> None:
    rng = random.Random(42)
    for length in (1, 9, 17, 55, 56, 63, 64, 65, 119, 200):
        key = bytes(rng.getrandbits(8) for _ in range(32))
        message = bytes(rng.getrandbits(8) for _ in range(length))
        assert hmac_rtl(mac, key, message) == hmac.new(key, message, hashlib.sha256).digest()


def test_hmac_tag_hidden_until_done(mac: CxxrtlSimulator) -> None:
    """The tag port must never show key-derived intermediate chaining values."""
    key = bytes(range(32))
    mac.poke("key", int.from_bytes(key, "big"))
    pulse(mac, "start")
    seen_nonzero_before_done = False
    message = b"AWB1 confidentiality check"
    index = 0
    while mac.peek("done") == 0:
        if index < len(message):
            mac.poke("msg_valid", 1)
            mac.poke("msg_byte", message[index])
            mac.poke("msg_last", int(index == len(message) - 1))
            mac.step()
            if mac.peek("msg_ready"):
                index += 1
        else:
            mac.poke("msg_valid", 0)
            mac.poke("msg_last", 0)
        if mac.peek("tag") != 0:
            seen_nonzero_before_done = True
        mac.tick()
    assert not seen_nonzero_before_done
    assert mac.peek("tag").to_bytes(32, "big") == hmac.new(key, message, hashlib.sha256).digest()
