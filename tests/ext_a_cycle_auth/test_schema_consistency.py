"""Single shared cross-layer schema (ARCHITECTURE.md §10): the RTL packages, the Python codecs and the golden
files must all agree with ``specs/protocol_schema.json``. (The Rust side is checked by
``firmware/flexheg/tests/golden_vectors.rs`` against the generated ``protocol_layout.txt``.)"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from hwgov.annexc import golden
from hwgov.annexc.gate_model import Reject
from hwgov.annexc.lease import Lease, Receipt, SuspensionOrder
from hwgov.annexc.schema import (
    SCHEMA,
    EnforcementMode,
    KeyProfile,
    LagPolicy,
    SchemaError,
    SuspensionArticle,
    WorkloadClass,
    load_schema,
)
from hwgov.sim import repo_root

_LOCALPARAM = re.compile(r"localparam\s+(?:int unsigned|logic\s*\[[^\]]+\])\s+(\w+)\s*=\s*([^;]+);")


def _sv_value(text: str) -> int:
    text = text.strip().replace("_", "")
    match = re.fullmatch(r"(\d+)'([dhb])([0-9a-fA-F]+)", text)
    if match:
        return int(match.group(3), {"d": 10, "h": 16, "b": 2}[match.group(2)])
    return int(text)


def _sv_params(path: str) -> dict[str, int]:
    source = (repo_root() / path).read_text(encoding="utf-8")
    out = {}
    for name, value in _LOCALPARAM.findall(source):
        try:
            out[name] = _sv_value(value)
        except ValueError:
            continue  # derived expressions (casts of other parameters) are not schema constants
    return out


def test_acg1_package_matches_schema() -> None:
    pkg = _sv_params("rtl/flexheg/acg1_pkg.sv")
    acl1, acg1 = SCHEMA.message("ACL1"), SCHEMA.message("ACG1")
    raw = json.loads((repo_root() / "specs" / "protocol_schema.json").read_text(encoding="utf-8"))
    assert pkg["ACG_OFF_TAG"] - pkg["ACG_OFF_LEASE"] == acl1.size == acg1.field("lease").size
    assert pkg["ACG1_SIZE"] == acg1.size
    assert pkg["ACG1_MAC_LEN"] == raw["messages"]["ACG1"]["mac_input"]["size"] == acg1.field("tag").offset
    assert pkg["ACG_OFF_LEASE"] == acg1.field("lease").offset
    assert pkg["ACG_OFF_TAG"] == acg1.field("tag").offset
    names = {
        "CHIP": "target_chip_id",
        "AUTH_ID": "authorization_id",
        "PROFILE": "key_profile",
        "MODE": "mode",
        "MASK": "workload_mask",
        "LAG": "lag_policy",
        "CYCLES": "allowed_cycles",
        "QUOTA": "cap_quota_cycles",
        "CKPT": "cleared_ckpt_digest",
        "RULESET": "ruleset_version",
        "MIN_FW": "min_fw_version",
        "NOT_AFTER": "not_after",
    }
    for suffix, field_name in names.items():
        assert pkg[f"ACL_OFF_{suffix}"] == acl1.field(field_name).offset, suffix
    assert set(names.values()) | {"magic"} == {f.name for f in acl1.fields}  # every field is covered
    assert pkg["ACG1_MAGIC"] == int.from_bytes(acg1.magic, "big")
    assert pkg["ACL1_MAGIC"] == int.from_bytes(acl1.magic, "big")


def test_rcp1_package_matches_schema() -> None:
    pkg = _sv_params("rtl/flexheg/rcp1_pkg.sv")
    rcp1 = SCHEMA.message("RCP1")
    names = {
        "MAGIC": "magic",
        "CHIP": "chip_id",
        "AUTH_ID": "authorization_id",
        "SEQ": "receipt_seq",
        "EPOCH": "ckpt_epoch",
        "CKPT": "ckpt_digest",
        "ACTIVE": "active_cycles",
        "IDLE": "whole_chip_idle_cycles",
        "STALLED": "stalled_cycles",
        "TOTAL": "total_cycles",
    }
    assert pkg["RCP1_SIZE"] == rcp1.size
    for suffix, field_name in names.items():
        assert pkg[f"RCP_OFF_{suffix}"] == rcp1.field(field_name).offset, suffix
    assert set(names.values()) == {f.name for f in rcp1.fields}
    assert pkg["RCP1_MAGIC"] == int.from_bytes(rcp1.magic, "big")


def test_enum_package_matches_schema() -> None:
    pkg = _sv_params("rtl/flexheg/cycle_auth_pkg.sv")
    for member in WorkloadClass:
        assert pkg[f"WL_{member.name}"] == member.value
    rtl_names = {
        "INTERNAL_LAG": "INTERNAL",
        "UNIFORM_LAG": "UNIFORM",
        "INTERNAL_LAG_SAFETY_CARVEOUT": "INTERNAL_SAFETY_CARVEOUT",
    }
    for policy in LagPolicy:
        assert pkg["LAG_" + rtl_names.get(policy.name, policy.name)] == policy.value
    assert pkg["MODE_ANNEX_C_CYCLE_LEASE"] == EnforcementMode.ANNEX_C_CYCLE_LEASE
    assert pkg["MODE_VCAD_QUOTA_GATED"] == EnforcementMode.VCAD_QUOTA_GATED
    assert pkg["CANONICAL_MODE1_MASK"] == SCHEMA.constants["canonical_mode1_workload_mask"]
    # The class predicates in silicon equal the schema's class sets.
    assert set(SCHEMA.capabilities_classes) == {5, 6, 7}
    assert set(SCHEMA.internal_classes) == {2, 3, 4, 5, 6, 7}


def test_core_reject_codes_match_the_twin() -> None:
    core = _sv_params("rtl/flexheg/cycle_lease_core.sv")
    for member in Reject:
        assert core[f"RJ_{member.name}"] == member.value, member.name


def test_python_codecs_place_every_field_at_its_schema_offset() -> None:
    lease = Lease(
        b"\xa1" * 32,
        0x0102030405060708,
        KeyProfile.MULTI_PARTY_QUORUM,
        EnforcementMode.VCAD_QUOTA_GATED,
        0x5A,
        LagPolicy.INTERNAL_LAG_SAFETY_CARVEOUT,
        0x1112131415161718,
        0x0001020304050607,
        b"\xc7" * 32,
        0x21222324,
        0x31323334,
        0x4142434445464748,
    )
    body = lease.body()
    spec = SCHEMA.message("ACL1")
    for name, expected in (
        ("target_chip_id", b"\xa1" * 32),
        ("authorization_id", (0x0102030405060708).to_bytes(8, "big")),
        ("key_profile", b"\x03"),
        ("mode", b"\x02"),
        ("workload_mask", b"\x5a"),
        ("lag_policy", b"\x03"),
        ("cleared_ckpt_digest", b"\xc7" * 32),
        ("min_fw_version", (0x31323334).to_bytes(4, "big")),
        ("not_after", (0x4142434445464748).to_bytes(8, "big")),
    ):
        field_spec = spec.field(name)
        assert body[field_spec.offset : field_spec.offset + field_spec.size] == expected, name
    assert Lease.parse(body) == lease
    order = SuspensionOrder(
        b"\xb2" * 32, 9, SuspensionArticle.ART_16_PROVISIONAL_MEASURE, 7, b"\xd9" * 32, 0x5152535455565758
    )
    sus1 = SCHEMA.message("SUS1").field("min_authorization_id")
    assert order.body()[sus1.offset : sus1.offset + sus1.size] == (0x5152535455565758).to_bytes(8, "big")
    assert SuspensionOrder.parse(order.body()) == order
    receipt = Receipt(b"\xe3" * 32, 77, 5, 9, b"\xf4" * 32, (10, 11, 12, 13, 14, 15, 16, 17), 3, 4, 1_000)
    assert Receipt.parse(receipt.body()) == receipt


def test_schema_loader_rejects_gaps_and_enum_drift(tmp_path: Path) -> None:
    raw = json.loads((repo_root() / "specs" / "protocol_schema.json").read_text(encoding="utf-8"))
    raw["messages"]["SUS1"]["fields"][2]["offset"] = 37  # a one-byte gap
    gap = tmp_path / "gap.json"
    gap.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(SchemaError, match="gap or overlap"):
        load_schema(gap)
    raw = json.loads((repo_root() / "specs" / "protocol_schema.json").read_text(encoding="utf-8"))
    raw["enums"]["workload_class"]["CAPABILITIES_RND"] = 4
    drift = tmp_path / "drift.json"
    drift.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(SchemaError, match="enum workload_class"):
        load_schema(drift)


def test_golden_files_are_reproducible_and_committed(tmp_path: Path) -> None:
    rendered = golden.render()
    for name, content in rendered.items():
        committed = (repo_root() / "specs" / "golden" / name).read_bytes()
        assert committed == content.encode("utf-8"), (
            f"{name} is stale: run python -m hwgov.annexc.golden --write"
        )
    written = golden.write(tmp_path)
    assert sorted(p.name for p in written) == sorted(rendered)
    assert all(p.read_bytes() == rendered[p.name].encode("utf-8") for p in written)
