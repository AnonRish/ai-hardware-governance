"""Adversarial #18 — auditor canary suppression and logging backdoor (PAI 3.2, Supplement B measure 10).

A dropped canary job (unlogged compute), a capabilities canary logged as non-capabilities (misclassification),
an under-reported canary (falsified fields) or a logging collector whose measured hash differs from the
reviewed build each fail the integrity audit; a missing, early, partial or forged liveness canary raises the
alarm by its silence.
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.annexc.schema import WorkloadClass
from hwgov.perimeter.canary import (
    ALL_ASSERTIONS,
    Assertion,
    CanaryAuditor,
    CanaryJob,
    LoggedJob,
    check_liveness,
    issue_canary,
    reconcile_canaries,
)
from hwgov.vcad.auditing import Severity, check_logging_code
from hwgov.wire import public_bytes

SECRET = hashlib.sha256(b"hwgov-test:canary-secret").digest()
PERIOD = 3_600
EPOCH = 1_700_000_000


def _jobs(auditor: CanaryAuditor) -> list[CanaryJob]:
    return [
        auditor.make_job(b"n1", "H100", 8, 600, WorkloadClass.CAPABILITIES_RND),
        auditor.make_job(b"n2", "GB200", 4, 300, WorkloadClass.EXTERNAL_INFERENCE),
        auditor.make_job(b"n3", "H100", 2, 900, WorkloadClass.NON_CAP_SAFETY_RND),
    ]


def _honest_ledger(jobs: list[CanaryJob]) -> dict[str, LoggedJob]:
    return {j.job_id: LoggedJob(j.job_id, j.gpu_type, j.chip_seconds, j.declared_class) for j in jobs}


def test_canary_ids_are_secret_and_recognisable_only_by_the_auditor() -> None:
    auditor = CanaryAuditor(SECRET)
    jobs = _jobs(auditor)
    assert all(len(j.job_id) == 32 and int(j.job_id, 16) >= 0 for j in jobs)
    assert auditor.is_canary(jobs[0].job_id, [b"n1", b"n2"])
    assert not CanaryAuditor(hashlib.sha256(b"other").digest()).is_canary(jobs[0].job_id, [b"n1"])
    assert reconcile_canaries(jobs, _honest_ledger(jobs)) == []


def test_dropped_misclassified_and_underreported_canaries_fail_integrity() -> None:
    jobs = _jobs(CanaryAuditor(SECRET))
    ledger = _honest_ledger(jobs)
    del ledger[jobs[1].job_id]
    cap = jobs[0]
    ledger[cap.job_id] = LoggedJob(
        cap.job_id, cap.gpu_type, cap.chip_seconds, WorkloadClass.NON_CAP_SAFETY_RND
    )
    safety = jobs[2]
    ledger[safety.job_id] = LoggedJob(safety.job_id, "GB200", safety.chip_seconds // 2, safety.declared_class)
    findings = reconcile_canaries(jobs, ledger)
    assert {a for f in findings for a in f.attacks} == {"2", "3", "7"}
    assert all(f.severity == Severity.VIOLATION for f in findings)


def test_logging_backdoor_is_caught_by_the_build_hash() -> None:
    reviewed = hashlib.sha256(b"collector v1.4 reviewed").digest()
    assert check_logging_code(reviewed, reviewed) == []
    (finding,) = check_logging_code(hashlib.sha256(b"collector v1.4 + filter").digest(), reviewed)
    assert finding.severity == Severity.VIOLATION and "2" in finding.attacks


def test_liveness_canary_silence_is_the_alarm() -> None:
    key = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"hwgov-test:inspectors").digest())
    pub = public_bytes(key)
    now = EPOCH + 3 * PERIOD + 10  # period 2 is the latest completed one
    good = issue_canary(key, 2, EPOCH + 3 * PERIOD + 1, ALL_ASSERTIONS)
    assert not check_liveness([good], pub, now, PERIOD, EPOCH).alarm
    assert check_liveness([], pub, now, PERIOD, EPOCH).alarm
    assert check_liveness(
        [issue_canary(key, 1, EPOCH + 2 * PERIOD + 1, ALL_ASSERTIONS)], pub, now, PERIOD, EPOCH
    ).alarm
    partial = issue_canary(key, 2, EPOCH + 3 * PERIOD + 1, ALL_ASSERTIONS & ~Assertion.NO_COMPELLED_CHANGES)
    status = check_liveness([partial], pub, now, PERIOD, EPOCH)
    assert status.alarm and "withholds" in status.reasons[0]
    early = issue_canary(key, 2, EPOCH + 2 * PERIOD + 5, ALL_ASSERTIONS)  # signed before the period ended
    assert check_liveness([early], pub, now, PERIOD, EPOCH).alarm
    forged = issue_canary(Ed25519PrivateKey.generate(), 2, EPOCH + 3 * PERIOD + 1, ALL_ASSERTIONS)
    assert check_liveness([forged], pub, now, PERIOD, EPOCH).alarm
    assert not check_liveness(
        [], pub, EPOCH + 5, PERIOD, EPOCH
    ).alarm  # nothing due before the first period ends
