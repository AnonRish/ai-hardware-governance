"""AI Technique Whitelist verifier (MIRI26 II.20, IV.2(b), IV.5) and exact-integer FLOP tiers (II.4-II.10)."""

from __future__ import annotations

import pytest

from hwgov.treaty.flop_tiers import (
    MONITORED_THRESHOLD,
    STRICT_POST_TRAINING_THRESHOLD,
    STRICT_THRESHOLD,
    FlopTier,
    classify_flop,
    counted_flop,
    flop_from_cycles,
)
from hwgov.treaty.whitelist import verify_training_code

CLEAN = """
import math
import torch
import torch.nn as nn
from torch.optim import AdamW
from torch.optim.lr_scheduler import CosineAnnealingLR

class Block(nn.Module):
    def __init__(self) -> None:
        super().__init__()
        self.ff = nn.Linear(64, 64)

def train(model, data, steps):
    opt = AdamW(model.parameters(), lr=3e-4)
    sched = CosineAnnealingLR(opt, steps)
    for x, y in data:
        loss = torch.nn.functional.cross_entropy(model(x), y)
        loss.backward()
        opt.step()
        sched.step()
    return math.sqrt(steps)
"""
DECLARED = {
    "optimizer": "adamw",
    "schedule": "cosine",
    "architecture": "mlp",
    "objective": "next_token_prediction",
}


def test_clean_script_with_matching_declaration_passes() -> None:
    report = verify_training_code(CLEAN, DECLARED)
    assert report.passed, report.violations
    assert report.techniques_in_code == {
        "optimizer:adamw",
        "schedule:cosine",
        "architecture:mlp",
        "objective:next_token_prediction",
    }


@pytest.mark.parametrize(
    ("mutation", "needle"),
    [
        ("import subprocess\nsubprocess.run(['curl', 'x'])", "subprocess"),
        ("import importlib\nm = importlib.import_module('evil')", "importlib"),
        ("exec('print(1)')", "exec"),
        ("f = getattr(torch.optim, name)", "getattr"),
        ("opt2 = getattr(torch.optim, 'SGD')(model.parameters())", "undeclared technique optimizer:sgd"),
        ("from torch.optim import *", "star"),
        ("import socket", "socket"),
        ("from .local_tricks import speedup", "relative"),
        ("k = torch.optim.SGD", "undeclared technique optimizer:sgd"),
        ("def oops(:\n    pass", "does not parse"),
        # Gate 3 audit finding 10: each of these passed before the verifier became allowlist-based.
        ("state = torch.load('ckpt.pt')", "prohibited call torch.load"),
        ("hub_model = torch.hub.load('org/repo', 'model')", "prohibited call torch.hub.load"),
        ("ext = torch.utils.cpp_extension.load_inline('k', '')", "prohibited call torch.utils.cpp_extension"),
        (
            "from torch.utils.cpp_extension import load_inline",
            "non-whitelisted module torch.utils.cpp_extension",
        ),
        ("import numpy\narr = numpy.load('x.npy', allow_pickle=True)", "prohibited call numpy.load"),
        ("evil = ().__class__.__base__.__subclasses__()", "dunder attribute __subclasses__"),
        ("loader = getattr(torch, 'load')", "prohibited call torch.load"),
        ("t = torch\nt.load('x')", "prohibited call torch.load"),
        ("def sneaky(m=torch):\n    return m.load('x')", "non-allowlisted name torch"),
        ("x = torch.frombuffer(b'', dtype=torch.uint8)", "non-allowlisted name torch.frombuffer"),
        ("torch.optim.SGD = AdamW", "rewrites an imported module"),
        ("setattr(torch.optim, 'SGD', AdamW)", "rewrites an imported module"),
        ("tensor_cls = getattr(torch, '__class__')", "dunder __class__"),
    ],
)
def test_unverifiable_or_unwhitelisted_code_fails(mutation: str, needle: str) -> None:
    report = verify_training_code(CLEAN + "\n" + mutation + "\n", DECLARED)
    assert not report.passed
    assert any(needle in message for _, message in report.violations), report.violations


def test_prohibited_or_unlisted_declared_techniques_fail() -> None:
    bad = dict(DECLARED, parallelism="low_communication_distributed_training")
    assert not verify_training_code(CLEAN, bad).passed
    assert not verify_training_code(CLEAN, dict(DECLARED, optimizer="learned_optimizer")).passed
    assert not verify_training_code(CLEAN, dict(DECLARED, optimizer="lion")).passed  # simply not listed
    missing = {k: v for k, v in DECLARED.items() if k != "schedule"}
    assert any("undeclared" in m for _, m in verify_training_code(CLEAN, missing).violations)


def test_flop_tiers_at_and_around_every_threshold_in_exact_integers() -> None:
    for threshold, tier in (
        (MONITORED_THRESHOLD, FlopTier.MONITORED),
        (STRICT_THRESHOLD, FlopTier.PROHIBITED),
    ):
        assert classify_flop(threshold, post_training=False) != tier  # "above" is exclusive
        assert classify_flop(threshold + 1, post_training=False) == tier
    assert (
        classify_flop(STRICT_POST_TRAINING_THRESHOLD + 1, post_training=True)
        == FlopTier.PROHIBITED_POST_TRAINING
    )
    assert classify_flop(STRICT_POST_TRAINING_THRESHOLD + 1, post_training=False) == FlopTier.MONITORED
    assert classify_flop(10**24 + 1, post_training=True) == FlopTier.PROHIBITED
    # 10^24 + 1 needs 80 bits: beyond u64, exact in Python ints and in the firmware's u128.
    assert (10**24 + 1).bit_length() == 80 and (10**24 + 1) > 2**64
    assert counted_flop(10**23, 2 * 10**23) == 2 * 10**23  # II.4: the higher count
    assert flop_from_cycles(10**15, 10**9) == 10**24
    with pytest.raises(ValueError, match="non-negative integer"):
        classify_flop(-1, post_training=False)
    with pytest.raises(ValueError, match="non-negative integer"):
        classify_flop(True, post_training=False)
