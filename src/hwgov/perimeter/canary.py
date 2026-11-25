"""Canary channel (Extension B): auditor-submitted canary workloads and a signed liveness canary.

1. **Canary workloads.** The embedded auditor has job-submission access (AIF tier 3) and spot-checks logging
   integrity (PAI 3.2). It submits jobs whose identities only it can recognise (``job_id`` derived with
   HMAC-SHA256 under an auditor secret, indistinguishable from ordinary random job ids) with a known size and
   a known Supplement C class. The company's ledger must contain every canary with matching chip-seconds
   (within tolerance) and the right class: a missing canary is evidence of unlogged compute (attack 2,
   measure 10); a canary logged as a non-capabilities class although it was submitted as capabilities R&D is
   evidence of misclassification (attack 7); an under-reported size is evidence of falsified fields
   (attack 3).
2. **Liveness canary.** The neutral verifier and the inspectors publish a signed statement every period that
   asserts the perimeter is intact, inspections were performed, no compelled changes were made and keys are
   uncompromised. Warrant-canary semantics: a missing, stale or partial statement is itself the alarm, so the
   signal survives a gag order. The consumer escalates (for example, a MIRI26 VII.3 power-off review).
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import IntFlag
from fractions import Fraction

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.annexc.lease import is_capabilities_class
from hwgov.annexc.schema import WorkloadClass
from hwgov.vcad.auditing import Finding, Severity
from hwgov.wire import sign, verify

CTX_CANARY_JOB = b"HWGOV-CANARY-JOB-v1"
CTX_LIVENESS = b"HWGOV-CANARY-LIVENESS-v1"


@dataclass(frozen=True)
class CanaryJob:
    job_id: str
    gpu_type: str
    chips: int
    seconds: int
    declared_class: WorkloadClass

    @property
    def chip_seconds(self) -> int:
        return self.chips * self.seconds


@dataclass(frozen=True)
class LoggedJob:
    """What the company's ledger says about a job id."""

    job_id: str
    gpu_type: str
    chip_seconds: int
    workload_class: WorkloadClass


class CanaryAuditor:
    def __init__(self, secret: bytes) -> None:
        if len(secret) < 32:
            raise ValueError("canary secret must be at least 256 bits")
        self._secret = secret

    def job_id(self, nonce: bytes) -> str:
        return hmac.new(self._secret, CTX_CANARY_JOB + nonce, hashlib.sha256).hexdigest()[:32]

    def make_job(
        self, nonce: bytes, gpu_type: str, chips: int, seconds: int, cls: WorkloadClass
    ) -> CanaryJob:
        if chips <= 0 or seconds <= 0:
            raise ValueError("a canary needs a positive size")
        return CanaryJob(self.job_id(nonce), gpu_type, chips, seconds, cls)

    def is_canary(self, job_id: str, nonces: Iterable[bytes]) -> bool:
        return any(hmac.compare_digest(self.job_id(n), job_id) for n in nonces)


def reconcile_canaries(
    jobs: Iterable[CanaryJob], ledger: Mapping[str, LoggedJob], tolerance: Fraction = Fraction(1, 20)
) -> list[Finding]:
    findings = []
    for job in jobs:
        logged = ledger.get(job.job_id)
        if logged is None:
            findings.append(
                Finding("canary", ("2",), Severity.VIOLATION, f"canary {job.job_id[:12]} missing from logs")
            )
            continue
        if logged.gpu_type != job.gpu_type:
            findings.append(
                Finding(
                    "canary",
                    ("3",),
                    Severity.VIOLATION,
                    f"canary {job.job_id[:12]} logged on {logged.gpu_type}, ran on {job.gpu_type}",
                )
            )
        if logged.chip_seconds < job.chip_seconds * (1 - tolerance):
            findings.append(
                Finding(
                    "canary",
                    ("3",),
                    Severity.VIOLATION,
                    f"canary {job.job_id[:12]} under-reported ({logged.chip_seconds} of "
                    f"{job.chip_seconds} chip-seconds)",
                )
            )
        if is_capabilities_class(job.declared_class) and not is_capabilities_class(logged.workload_class):
            findings.append(
                Finding(
                    "canary",
                    ("7",),
                    Severity.VIOLATION,
                    f"capabilities canary {job.job_id[:12]} logged as {logged.workload_class.name}",
                )
            )
    return findings


class Assertion(IntFlag):
    PERIMETER_INTACT = 1
    INSPECTIONS_PERFORMED = 2
    NO_COMPELLED_CHANGES = 4
    KEYS_UNCOMPROMISED = 8


ALL_ASSERTIONS = (
    Assertion.PERIMETER_INTACT
    | Assertion.INSPECTIONS_PERFORMED
    | Assertion.NO_COMPELLED_CHANGES
    | Assertion.KEYS_UNCOMPROMISED
)


@dataclass(frozen=True)
class LivenessCanary:
    period: int
    issued_at: int
    assertions: Assertion
    signature: bytes

    def body(self) -> bytes:
        return struct.pack(">QQB", self.period, self.issued_at, int(self.assertions))


def issue_canary(
    key: Ed25519PrivateKey, period: int, issued_at: int, assertions: Assertion
) -> LivenessCanary:
    unsigned = LivenessCanary(period, issued_at, assertions, b"")
    return LivenessCanary(period, issued_at, assertions, sign(key, CTX_LIVENESS, unsigned.body()))


@dataclass(frozen=True)
class CanaryStatus:
    alarm: bool
    reasons: tuple[str, ...]


def check_liveness(
    canaries: Iterable[LivenessCanary], public_key: bytes, now: int, period_seconds: int, epoch_start: int
) -> CanaryStatus:
    """The canary for the most recently *completed* period must be present, fresh, signed and complete."""
    if now < epoch_start + period_seconds:
        return CanaryStatus(False, ())
    due = (now - epoch_start) // period_seconds - 1
    valid = {c.period: c for c in canaries if verify(public_key, CTX_LIVENESS, c.body(), c.signature)}
    reasons = []
    latest = valid.get(due)
    if latest is None:
        reasons.append(f"no valid canary for period {due} (silence is the alarm)")
    else:
        if latest.issued_at < epoch_start + (due + 1) * period_seconds:
            reasons.append(f"canary for period {due} issued before the period ended")
        missing = ALL_ASSERTIONS & ~latest.assertions
        if missing:
            reasons.append(f"canary for period {due} withholds {missing!r}")
    return CanaryStatus(bool(reasons), tuple(reasons))
