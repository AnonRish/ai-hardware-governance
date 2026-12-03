"""Bridge to ``tools/zk_vcad`` (Rust): zero-knowledge VCAD / Annex B.2 disclosure proofs (ARCHITECTURE.md
§20).

``[PROTOTYPE_CRYPTO_REQUIRES_AUDIT]``: Pedersen commitments over Ristretto255 with Schnorr linear-sum and
bit-decomposition range proofs (no SNARK / STARK crate is cached offline; see ``tools/zk_vcad/src/lib.rs`` for
the construction, the trust model and the soundness argument).

* **Statement 1 (quota and completeness)** - every registered chip reports one signed period receipt;
  capabilities-class cycles summed over the fleet are at most ``capabilities_quota_cycles``; active +
  whole-chip-idle cycles reconcile with the contracted capacity within the tolerance. Per-chip counters stay
  hidden.
* **Statement 2 (deployment lag)** - every internal R&D execution receipt of the period ran a notarised
  checkpoint whose committed creation epoch precedes the execution by at least ``deployment_lag_days``.

The issuing commands model the chip's secure processor and the checkpoint notary (they commit and sign); the
operator proves; the verifier checks. Documents are the crate's strict line format; this module only assembles
them from issued records and runs the binary.
"""

from __future__ import annotations

import functools
import os
import re
import secrets
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from hwgov.sim.toolchain import ToolchainError, repo_root

MAGIC = "hwgov-zk-vcad 1"
SECONDS_PER_DAY = 86_400


def crate_dir() -> Path:
    return repo_root() / "tools" / "zk_vcad"


@functools.cache
def binary() -> Path:
    """Build (``cargo build --release --offline``, a no-op when current) and return ``zk-vcad`` (once per
    process)."""
    cargo = shutil.which("cargo")
    if cargo is None:
        raise ToolchainError("cargo not found (needed for tools/zk_vcad)")
    crate = crate_dir()
    proc = subprocess.run(  # noqa: S603 - fixed toolchain executable and arguments
        [cargo, "build", "--release", "--offline", "--quiet", "--manifest-path", str(crate / "Cargo.toml")],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "CARGO_TARGET_DIR": str(crate / "target")},
    )
    exe = crate / "target" / "release" / ("zk-vcad.exe" if sys.platform == "win32" else "zk-vcad")
    if proc.returncode != 0 or not exe.is_file():
        raise ToolchainError(f"building tools/zk_vcad failed:\n{proc.stderr[-4000:]}")
    return exe


def _run(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - the crate's own binary
        [str(binary()), *args], capture_output=True, text=True, check=False, timeout=3_600
    )


def _issue(args: Sequence[str]) -> tuple[str, str]:
    proc = _run(args)
    lines = proc.stdout.splitlines()
    if proc.returncode != 0 or len(lines) != 2:
        raise ToolchainError(f"zk-vcad {args[0]} failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return lines[0], lines[1]


@dataclass(frozen=True)
class Issued:
    """A published record (statement line) and its opening (witness line, kept by the operator)."""

    record: str
    opening: str


def public_key(seed: bytes) -> bytes:
    """The Ed25519 attestation public key of an issuer secret."""
    proc = _run(["keygen", seed.hex()])
    match = re.fullmatch(r"public ([0-9a-f]{64})\n?", proc.stdout)
    if proc.returncode != 0 or match is None:
        raise ToolchainError(f"zk-vcad keygen failed: {proc.stderr.strip()}")
    return bytes.fromhex(match.group(1))


def issue_period(
    seed: bytes, start: int, end: int, *, cap: int, active: int, idle: int, exec_count: int
) -> Issued:
    """The chip's period receipt: commitments to its meter deltas, signed."""
    record, opening = _issue(
        ["issue-period", seed.hex(), str(start), str(end), str(cap), str(active), str(idle), str(exec_count)]
    )
    return Issued(record, opening)


def issue_checkpoint(seed: bytes, digest: bytes, epoch: int) -> Issued:
    """The notary's checkpoint record: commitments to the digest and the creation epoch, signed."""
    record, opening = _issue(["issue-checkpoint", seed.hex(), digest.hex(), str(epoch)])
    return Issued(record, opening)


def issue_exec(seed: bytes, *, period_start: int, seq: int, epoch: int, digest: bytes, link: int) -> Issued:
    """The chip's execution receipt for an internal R&D execution of checkpoint ``digest``."""
    record, opening = _issue(
        ["issue-exec", seed.hex(), str(period_start), str(seq), str(epoch), digest.hex(), str(link)]
    )
    return Issued(record, opening)


def _doc(header: str, lines: Sequence[str]) -> str:
    return "\n".join([MAGIC, header, *lines, "end"]) + "\n"


def quota_statement(
    context: bytes,
    period: tuple[int, int],
    registry: Sequence[bytes],
    receipts: Sequence[Issued],
    *,
    quota: int,
    capacity: int,
    tolerance: int,
    bits: int,
) -> tuple[str, str]:
    """Statement 1 and its witness."""
    lines = [
        f"context {context.hex()}",
        f"period {period[0]} {period[1]}",
        f"quota {quota}",
        f"capacity {capacity}",
        f"tolerance {tolerance}",
        f"bits {bits}",
        *(f"chip {k.hex()}" for k in registry),
        *(r.record for r in receipts),
    ]
    return _doc("statement quota", lines), _doc("witness quota", [r.opening for r in receipts])


def lag_statement(
    context: bytes,
    period: tuple[int, int],
    *,
    registry: Sequence[bytes],
    notaries: Sequence[bytes],
    checkpoints: Sequence[Issued],
    period_receipts: Sequence[Issued],
    executions: Sequence[Issued],
    lag_days: int,
    bits: int,
) -> tuple[str, str]:
    """Statement 2 and its witness. ``registry`` is every chip that must report (as in Statement 1): a chip
    left out with all its executions makes the statement fail its public checks."""
    lines = [
        f"context {context.hex()}",
        f"period {period[0]} {period[1]}",
        f"lag_days {lag_days}",
        f"bits {bits}",
        *(f"chip {k.hex()}" for k in registry),
        *(f"notary {k.hex()}" for k in notaries),
        *(c.record for c in checkpoints),
        *(r.record for r in period_receipts),
        *(e.record for e in executions),
    ]
    witness = [c.opening for c in checkpoints] + [e.opening for e in executions]
    return _doc("statement lag", lines), _doc("witness lag", witness)


@dataclass(frozen=True)
class Run:
    """Outcome of a prove / forge / verify run."""

    ok: bool
    message: str
    proof_bytes: int = 0
    millis: float = 0.0


_PROVED = re.compile(r"(PROVED|FORGED) (quota|lag) bytes=(\d+) prove_ms=([\d.]+)")
_VALID = re.compile(r"VALID (quota|lag) verify_ms=([\d.]+)")


def prove(
    statement: str, witness: str, proof: Path, *, seed: bytes | None = None, forge: bool = False
) -> Run:
    """Prove (or, for negative tests, forge) into ``proof``. The prover's seed is fresh randomness unless
    given. A false statement is refused (``ok`` False)."""
    proof.parent.mkdir(parents=True, exist_ok=True)
    st, wt = proof.with_suffix(".statement"), proof.with_suffix(".witness")
    st.write_text(statement, encoding="ascii")
    wt.write_text(witness, encoding="ascii")
    seed = secrets.token_bytes(32) if seed is None else seed
    proc = _run(["forge" if forge else "prove", str(st), str(wt), seed.hex(), str(proof)])
    out = proc.stdout.strip()
    if proc.returncode == 2 and out.startswith("REFUSED: "):
        return Run(False, out.removeprefix("REFUSED: "))
    match = _PROVED.fullmatch(out)
    if proc.returncode != 0 or match is None:
        raise ToolchainError(f"zk-vcad prove failed: {proc.stderr.strip() or out}")
    return Run(True, out, int(match.group(3)), float(match.group(4)))


def verify(statement: str, proof: Path) -> Run:
    """Verify ``proof`` against ``statement`` (the verifier sees only public data)."""
    st = proof.with_suffix(".verify-statement")
    st.write_text(statement, encoding="ascii")
    proc = _run(["verify", str(st), str(proof)])
    out = proc.stdout.strip()
    if proc.returncode == 1 and out.startswith("INVALID: "):
        return Run(False, out.removeprefix("INVALID: "))
    match = _VALID.fullmatch(out)
    if proc.returncode != 0 or match is None:
        raise ToolchainError(f"zk-vcad verify failed: {proc.stderr.strip() or out}")
    return Run(True, out, 0, float(match.group(2)))


@dataclass(frozen=True)
class Bench:
    statement: str  # quota | lag
    items: int  # receipts (quota) or executions (lag)
    bits: int
    proof_bytes: int
    prove_ms: float
    verify_ms: float


_BENCH = re.compile(
    r"BENCH (quota|lag) (?:receipts|executions)=(\d+) bits=(\d+) proof_bytes=(\d+) "
    r"prove_ms=([\d.]+) verify_ms=([\d.]+)"
)


def bench(chips: int, executions_per_chip: int, quota_bits: int, lag_bits: int, repeats: int) -> list[Bench]:
    """Median prover / verifier time and proof size of both statements on the crate's synthetic fleet."""
    proc = _run(["bench", str(chips), str(executions_per_chip), str(quota_bits), str(lag_bits), str(repeats)])
    rows = [m for line in proc.stdout.splitlines() if (m := _BENCH.fullmatch(line.strip()))]
    if proc.returncode != 0 or len(rows) != 2:
        raise ToolchainError(f"zk-vcad bench failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return [
        Bench(
            m.group(1),
            int(m.group(2)),
            int(m.group(3)),
            int(m.group(4)),
            float(m.group(5)),
            float(m.group(6)),
        )
        for m in rows
    ]


def quota_proof_bytes(bits: int) -> int:
    """Size of a Statement 1 proof: three range proofs and three linear-sum proofs."""
    return 3 * (32 + 128 * bits + 64)


def lag_proof_bytes(bits: int, executions: int) -> int:
    """Size of a Statement 2 proof: per execution an equality proof, a range proof and a linear-sum proof."""
    return executions * (64 + 32 + 128 * bits + 64)
