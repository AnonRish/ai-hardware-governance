"""Deterministic cross-layer golden vectors for Extension A (ARCHITECTURE.md §10).

``python -m hwgov.annexc.golden --write`` regenerates ``specs/golden/annexc_vectors.json`` (read by the
Python tests and the RTL co-simulation), ``specs/golden/annexc_vectors.txt`` (the same vectors as flat
``key value`` lines for the Rust test, which has no JSON parser) and ``specs/golden/protocol_layout.txt``
(field offsets from the schema). Every input is derived from fixed labels (Ed25519 signatures are
deterministic, RFC 8032), so the files are byte-for-byte reproducible; the test-suite regenerates them and
requires equality, the Rust test replays them against the firmware (leases, suspension order, RCP1 MAC and
countersignature), and the RTL test replays the golden ACG1 messages in simulation. Silicon RCP1 tags are
checked differently: the RTL test has the telemetry block MAC its own (randomised) meter snapshot and
recomputes that tag in Python — the golden RCP1 receipt itself is not replayed through the RTL.
Large integers are written as decimal strings.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from hwgov.annexc.lease import (
    ACL1,
    CTX_LEASE,
    CTX_RECEIPT,
    CTX_SUSPEND,
    KDF_SALT,
    Lease,
    LeaseAuthority,
    Receipt,
    SuspensionOrder,
    device_id_of,
    gate_key,
    gate_message,
    mask_of,
    receipt_tag,
    sign_quorum,
    telemetry_key,
    verify_lease,
)
from hwgov.annexc.schema import (
    EnforcementMode,
    KeyProfile,
    LagPolicy,
    SuspensionArticle,
    WorkloadClass,
    layout_lines,
)
from hwgov.sim.toolchain import repo_root
from hwgov.treaty.flop_tiers import FlopTier, classify_flop
from hwgov.wire import public_bytes, sign

GOLDEN_DIR = Path("specs") / "golden"
BOOT_COUNTER = 7
NOT_AFTER = 2_000_000_000  # validity end of the golden leases (secure-clock seconds)


def golden_key(label: str) -> Ed25519PrivateKey:
    """Deterministic Ed25519 key from a label (golden vectors and tests only)."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"hwgov-golden:{label}".encode()).digest())


@dataclass(frozen=True)
class DeviceIdentity:
    """Python mirror of ``flexheg_fw::hsm::KeyManager::from_seed``."""

    root_seed: bytes
    attest_key: Ed25519PrivateKey
    attest_public: bytes
    device_id: bytes

    @classmethod
    def from_seed(cls, root_seed: bytes) -> DeviceIdentity:
        attest_seed = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=KDF_SALT, info=b"flexheg/attest"
        ).derive(root_seed)
        key = Ed25519PrivateKey.from_private_bytes(attest_seed)
        public = public_bytes(key)
        return cls(root_seed, key, public, device_id_of(public))


def _authority(profile: KeyProfile) -> tuple[list[Ed25519PrivateKey], LeaseAuthority]:
    if profile == KeyProfile.DOMESTIC_STATE:
        keys = [golden_key("state:0")]
        return keys, LeaseAuthority(profile, (public_bytes(keys[0]),), 1)
    if profile == KeyProfile.INTERNATIONAL_AGENCY:
        keys = [golden_key("agency:0")]
        return keys, LeaseAuthority(profile, (public_bytes(keys[0]),), 1)
    keys = [golden_key(f"quorum:{i}") for i in range(3)]
    return keys, LeaseAuthority(profile, tuple(public_bytes(k) for k in keys), 2)


def _raw_lease_body(lease: Lease, **override: int) -> bytes:
    """An ACL1 body that bypasses ``Lease.validate`` (to produce deliberately invalid vectors)."""
    body = bytearray(
        Lease.annex_c(lease.target_chip_id, 1, 1, lease.key_profile, not_after=lease.not_after).body()
    )
    values = {
        "authorization_id": lease.authorization_id,
        "key_profile": int(lease.key_profile),
        "mode": int(lease.mode),
        "workload_mask": lease.workload_mask,
        "lag_policy": int(lease.lag_policy),
        "allowed_cycles": lease.allowed_cycles,
        "cap_quota_cycles": lease.cap_quota_cycles,
        "ruleset_version": lease.ruleset_version,
        "min_fw_version": lease.min_fw_version,
        "not_after": lease.not_after,
    }
    for name, value in values.items():
        spec = ACL1.field(name)
        body[spec.offset : spec.offset + spec.size] = override.get(name, value).to_bytes(spec.size, "big")
    ckpt = ACL1.field("cleared_ckpt_digest")
    body[ckpt.offset : ckpt.offset + ckpt.size] = lease.cleared_ckpt_digest
    return bytes(body)


def build() -> dict[str, object]:
    """All golden vectors as a JSON-serialisable document."""
    device = DeviceIdentity.from_seed(hashlib.sha256(b"hwgov-golden:device-root").digest())
    k_gate = gate_key(device.root_seed, BOOT_COUNTER)
    k_tel = telemetry_key(device.root_seed, BOOT_COUNTER)
    chip = device.device_id
    cleared = hashlib.sha256(b"hwgov-golden:checkpoint-cleared").digest()

    vcad_mask = mask_of(
        [
            WorkloadClass.EXTERNAL_INFERENCE,
            WorkloadClass.SAFEGUARD_MONITOR,
            WorkloadClass.NON_CAP_SAFETY_RND,
            WorkloadClass.CAPABILITIES_RND,
        ]
    )
    cases: list[tuple[str, KeyProfile, Lease, list[int], str]] = [
        (
            "domestic_mode1",
            KeyProfile.DOMESTIC_STATE,
            Lease.annex_c(chip, 1, 1_000, KeyProfile.DOMESTIC_STATE, not_after=NOT_AFTER),
            [0],
            "OK",
        ),
        (
            "agency_vcad",
            KeyProfile.INTERNATIONAL_AGENCY,
            Lease(
                chip,
                2,
                KeyProfile.INTERNATIONAL_AGENCY,
                EnforcementMode.VCAD_QUOTA_GATED,
                vcad_mask,
                LagPolicy.INTERNAL_LAG,
                5_000,
                1_000,
                cleared,
                3,
                2,
                NOT_AFTER,
            ),
            [0],
            "OK",
        ),
        (
            "quorum_2_of_3",
            KeyProfile.MULTI_PARTY_QUORUM,
            Lease.annex_c(
                chip, 3, 2**40, KeyProfile.MULTI_PARTY_QUORUM, not_after=NOT_AFTER, ruleset_version=4
            ),
            [0, 2],
            "OK",
        ),
        (
            "quorum_1_of_3",
            KeyProfile.MULTI_PARTY_QUORUM,
            Lease.annex_c(chip, 4, 64, KeyProfile.MULTI_PARTY_QUORUM, not_after=NOT_AFTER),
            [1],
            "QuorumNotMet(1/2)",
        ),
    ]
    leases: list[dict[str, object]] = []
    for name, profile, lease, signers, expect in cases:
        keys, authority = _authority(profile)
        body = lease.body()
        message = sign_quorum(body, CTX_LEASE, keys, signers)
        if expect == "OK":
            assert verify_lease(message, authority) == lease
        leases.append(_lease_entry(name, authority, body=body, message=message, k_gate=k_gate, expect=expect))
    # Deliberately invalid bodies, correctly signed: the firmware must reject them on content.
    keys, authority = _authority(KeyProfile.INTERNATIONAL_AGENCY)
    base = Lease(
        chip,
        5,
        KeyProfile.INTERNATIONAL_AGENCY,
        EnforcementMode.VCAD_QUOTA_GATED,
        vcad_mask,
        LagPolicy.NONE,
        100,
        10,
        bytes(32),
        3,
        1,
        NOT_AFTER,
    )
    for name, override, expect in (
        ("quota_above_cycles", {"cap_quota_cycles": 101}, "BadLease"),
        ("noncanonical_mode1", {"mode": int(EnforcementMode.ANNEX_C_CYCLE_LEASE)}, "BadLease"),
        ("zero_cycles", {"allowed_cycles": 0, "cap_quota_cycles": 0}, "BadLease"),
        ("zero_not_after", {"not_after": 0}, "BadLease"),
    ):
        body = _raw_lease_body(base, **override)
        leases.append(
            _lease_entry(
                name,
                authority,
                body=body,
                message=sign_quorum(body, CTX_LEASE, keys, [0]),
                k_gate=k_gate,
                expect=expect,
            )
        )

    order = SuspensionOrder(
        chip,
        1,
        SuspensionArticle.ART_8_EMERGENCY,
        1_000,
        hashlib.sha256(b"hwgov-golden:finding").digest(),
        5,  # every lease issued before the order (IDs 1-4) is void from then on
    )
    agency_keys, agency = _authority(KeyProfile.INTERNATIONAL_AGENCY)
    suspension = {
        "profile": int(agency.profile),
        "keys": [k.hex() for k in agency.public_keys],
        "threshold": agency.threshold,
        "body": order.body().hex(),
        "message": sign_quorum(order.body(), CTX_SUSPEND, agency_keys, [0]).hex(),
    }

    receipt = Receipt(chip, 2, 1, 0, cleared, (1_000, 50, 0, 0, 200, 700, 0, 0), 400, 300, 2_650)
    rbody = receipt.body()
    receipt_doc = {
        "body": rbody.hex(),
        "tag": receipt_tag(k_tel, rbody).hex(),
        "countersignature": sign(device.attest_key, CTX_RECEIPT, rbody).hex(),
    }

    tiers = [
        (10**22, False),
        (10**22 + 1, False),
        (10**23, True),
        (10**23 + 1, True),
        (10**23 + 1, False),
        (10**24, False),
        (10**24 + 1, False),
        (10**24 + 1, True),
        (2**64 - 1, False),
        (2**100, False),
    ]
    tier_doc = [
        {"flop": str(flop), "post_training": post, "tier": classify_flop(flop, post_training=post).name}
        for flop, post in tiers
    ]
    # PAI appendix A1 worked example (chip-hours x ratio, ratios in hundredths).
    h100e = [
        {
            "bucket": bucket,
            "chip_hours": str(chips * 240),
            "ratio_centi": ratio,
            "centi_h100e_hours": str(chips * 240 * ratio),
        }
        for bucket, chips, ratio in (
            ("frontier_training_run", 129_000, 250),
            ("experiments", 543_000, 233),
            ("serving_trained_on", 70_000, 66),
            ("serving_customers", 720_000, 66),
            ("safeguard_classifiers", 100_000, 100),
            ("non_capabilities_rnd", 100_000, 100),
            ("idle", 174_000, 100),
        )
    ]
    return {
        "generator": "python -m hwgov.annexc.golden --write",
        "kdf": {
            "root_seed": device.root_seed.hex(),
            "boot_counter": BOOT_COUNTER,
            "attest_public": device.attest_public.hex(),
            "device_id": device.device_id.hex(),
            "k_gate": k_gate.hex(),
            "k_tel": k_tel.hex(),
        },
        "leases": leases,
        "suspension": suspension,
        "receipt": receipt_doc,
        "flop_tiers": tier_doc,
        "h100e": h100e,
        "tier_names": [tier.name for tier in FlopTier],
    }


def _lease_entry(
    name: str, authority: LeaseAuthority, *, body: bytes, message: bytes, k_gate: bytes, expect: str
) -> dict[str, object]:
    return {
        "name": name,
        "profile": int(authority.profile),
        "keys": [k.hex() for k in authority.public_keys],
        "threshold": authority.threshold,
        "body": body.hex(),
        "message": message.hex(),
        "acg1": gate_message(body, k_gate).hex(),
        "expect": expect,
    }


def to_text(doc: dict[str, object]) -> str:
    """Flat ``key value`` lines for the Rust test."""
    lines: list[str] = []
    kdf = doc["kdf"]
    assert isinstance(kdf, dict)
    lines += [f"kdf.{key} {value}" for key, value in kdf.items()]
    leases = doc["leases"]
    assert isinstance(leases, list)
    for entry in leases:
        name = entry["name"]
        for key in ("profile", "threshold", "body", "message", "acg1", "expect"):
            lines.append(f"lease.{name}.{key} {entry[key]}")
        lines.append(f"lease.{name}.keys {','.join(entry['keys'])}")
    suspension = doc["suspension"]
    assert isinstance(suspension, dict)
    lines += [
        f"suspension.{key} {value if key != 'keys' else ','.join(value)}" for key, value in suspension.items()
    ]
    receipt = doc["receipt"]
    assert isinstance(receipt, dict)
    lines += [f"receipt.{key} {value}" for key, value in receipt.items()]
    tiers = doc["flop_tiers"]
    assert isinstance(tiers, list)
    lines += [f"tier {t['flop']} {int(t['post_training'])} {t['tier']}" for t in tiers]
    h100e = doc["h100e"]
    assert isinstance(h100e, list)
    lines += [f"h100e {h['chip_hours']} {h['ratio_centi']} {h['centi_h100e_hours']}" for h in h100e]
    return "\n".join(lines) + "\n"


def render() -> dict[str, str]:
    """File name -> exact file content (LF line endings)."""
    doc = build()
    return {
        "annexc_vectors.json": json.dumps(doc, indent=2, sort_keys=True) + "\n",
        "annexc_vectors.txt": to_text(doc),
        "protocol_layout.txt": "\n".join(layout_lines()) + "\n",
    }


def write(directory: Path | None = None) -> list[Path]:
    target = directory or (repo_root() / GOLDEN_DIR)
    target.mkdir(parents=True, exist_ok=True)
    written = []
    for name, content in render().items():
        path = target / name
        path.write_bytes(content.encode("utf-8"))
        written.append(path)
    return written


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate or check the Extension A golden vectors")
    parser.add_argument("--write", action="store_true", help="rewrite specs/golden/*")
    args = parser.parse_args()
    if args.write:
        for path in write():
            print(f"wrote {path}")  # noqa: T201 - CLI output
        return
    stale = [
        name
        for name, content in render().items()
        if (repo_root() / GOLDEN_DIR / name).read_bytes() != content.encode("utf-8")
    ]
    print("golden vectors up to date" if not stale else f"stale: {stale}")  # noqa: T201 - CLI output
    raise SystemExit(1 if stale else 0)


if __name__ == "__main__":
    main()
