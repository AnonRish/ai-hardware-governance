"""Multi-GPU TEE attestation chain: training -> evaluation -> deployment (MIRI pp. 33-34, 69).

MIRI caveats carried into THREAT_MODEL_AND_ASSUMPTIONS.md: H100 Confidential Computing attests a *single*
GPU and has not been validated against the most capable (OC5) attackers; multi-GPU training needs every
participating device attested and bound into one record. This module models that *protocol* with
simulated device keys and a simulated vendor root — it does not parse or validate real NVIDIA reports.

* Device certificates: vendor root signs (device_id, device public key); a revocation list is honoured.
* Stage record: per-GPU reports (stage, code measurement, input digest, shard output digest, verifier
  nonce, device index) signed by each device; the stage output is a Merkle root over shard digests in
  device-index order, so a missing, duplicated or substituted shard changes the root.
* Chain: eval.input == train.output; deploy.input == eval model id; deploy's model must have a passing,
  signed evaluation; code measurements must be on each stage's whitelist; nonces are verifier-fresh.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.wire import public_bytes, sign, verify

CTX_CERT = b"HWGOV-TEE-DEVICE-CERT-v1"
CTX_REPORT = b"HWGOV-TEE-REPORT-v1"
CTX_EVAL = b"HWGOV-TEE-EVAL-RESULT-v1"
STAGES = ("train", "eval", "deploy")


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"empty").digest()
    level = [hashlib.sha256(b"\x00" + leaf).digest() for leaf in leaves]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0]


@dataclass(frozen=True)
class DeviceCert:
    device_id: bytes
    public_key: bytes
    signature: bytes

    def body(self) -> bytes:
        return self.device_id + self.public_key


class Vendor:
    """Simulated device-vendor root of trust."""

    def __init__(self) -> None:
        self._root = Ed25519PrivateKey.generate()
        self.root_public = public_bytes(self._root)

    def issue(self, device_public: bytes) -> DeviceCert:
        device_id = hashlib.sha256(device_public).digest()
        return DeviceCert(device_id, device_public, sign(self._root, CTX_CERT, device_id + device_public))


class Gpu:
    def __init__(self, vendor: Vendor | None) -> None:
        self._key = Ed25519PrivateKey.generate()
        pub = public_bytes(self._key)
        self.cert = (
            vendor.issue(pub) if vendor else DeviceCert(hashlib.sha256(pub).digest(), pub, b"\x00" * 64)
        )

    def sign_result(self, model_id: bytes, passed: bool) -> EvalResult:
        """Evaluation verdict signed inside this GPU's TEE (the evaluation stage's device 0)."""
        result = EvalResult(model_id, passed, b"")
        return EvalResult(model_id, passed, sign(self._key, CTX_EVAL, result.body()))

    def report(
        self, stage: str, code: bytes, input_digest: bytes, shard: bytes, *, nonce: bytes, index: int
    ) -> Report:
        body = stage.encode() + code + input_digest + shard + nonce + struct.pack(">I", index)
        return Report(
            self.cert, stage, code, input_digest, shard, nonce, index, sign(self._key, CTX_REPORT, body)
        )


@dataclass(frozen=True)
class Report:
    cert: DeviceCert
    stage: str
    code: bytes
    input_digest: bytes
    shard: bytes
    nonce: bytes
    index: int
    signature: bytes

    def body(self) -> bytes:
        return (
            self.stage.encode()
            + self.code
            + self.input_digest
            + self.shard
            + self.nonce
            + struct.pack(">I", self.index)
        )


@dataclass(frozen=True)
class StageRecord:
    stage: str
    code: bytes
    input_digest: bytes
    declared_devices: int
    reports: tuple[Report, ...]

    @property
    def output(self) -> bytes:
        return merkle_root([r.shard for r in sorted(self.reports, key=lambda r: r.index)])


def run_stage(
    gpus: list[Gpu], stage: str, code: bytes, input_digest: bytes, shards: list[bytes], *, nonce: bytes
) -> StageRecord:
    reports = tuple(
        g.report(stage, code, input_digest, s, nonce=nonce, index=i)
        for i, (g, s) in enumerate(zip(gpus, shards, strict=True))
    )
    return StageRecord(stage, code, input_digest, len(gpus), reports)


@dataclass(frozen=True)
class EvalResult:
    model_id: bytes
    passed: bool
    signature: bytes  # by the evaluation stage's device 0 (inside its TEE)

    def body(self) -> bytes:
        return self.model_id + bytes([self.passed])


@dataclass
class ChainPolicy:
    vendor_root: bytes
    whitelist: dict[str, set[bytes]]
    revoked: set[bytes] = field(default_factory=set)


def verify_stage(record: StageRecord, policy: ChainPolicy, nonce: bytes) -> list[str]:
    problems: list[str] = []
    tag = record.stage
    if record.code not in policy.whitelist.get(record.stage, set()):
        problems.append(f"{tag}: code measurement not whitelisted")
    if len(record.reports) != record.declared_devices:
        problems.append(
            f"{tag}: {len(record.reports)} reports for {record.declared_devices} declared devices"
        )
    if sorted(r.index for r in record.reports) != list(range(len(record.reports))):
        problems.append(f"{tag}: device indices missing or duplicated")
    if len({r.cert.device_id for r in record.reports}) != len(record.reports):
        problems.append(f"{tag}: the same device reported twice")
    for r in record.reports:
        who = f"{tag}/gpu{r.index}"
        if not verify(policy.vendor_root, CTX_CERT, r.cert.body(), r.cert.signature):
            problems.append(f"{who}: device certificate not issued by the vendor root")
        if r.cert.device_id in policy.revoked:
            problems.append(f"{who}: device certificate revoked")
        if not verify(r.cert.public_key, CTX_REPORT, r.body(), r.signature):
            problems.append(f"{who}: bad report signature")
        if (r.stage, r.code, r.input_digest, r.nonce) != (
            record.stage,
            record.code,
            record.input_digest,
            nonce,
        ):
            problems.append(f"{who}: report not bound to this stage / input / fresh nonce")
    return problems


def verify_chain(
    train: StageRecord,
    evaluation: StageRecord,
    result: EvalResult,
    deploy: StageRecord,
    *,
    policy: ChainPolicy,
    nonces: dict[str, bytes],
) -> list[str]:
    problems = verify_stage(train, policy, nonces["train"])
    problems += verify_stage(evaluation, policy, nonces["eval"])
    problems += verify_stage(deploy, policy, nonces["deploy"])
    model_id = train.output
    if evaluation.input_digest != model_id:
        problems.append("eval: evaluated a different model than the attested training output")
    evaluator = evaluation.reports[0].cert.public_key if evaluation.reports else b""
    if result.model_id != model_id or not verify(evaluator, CTX_EVAL, result.body(), result.signature):
        problems.append("eval: result not signed inside the evaluation TEE for this model")
    elif not result.passed:
        problems.append("eval: model failed evaluation")
    if deploy.input_digest != model_id:
        problems.append("deploy: deployed model is not the evaluated model")
    return problems
