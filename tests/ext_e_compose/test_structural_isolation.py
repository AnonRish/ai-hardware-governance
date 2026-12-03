"""Structural isolation in gov_compose_top (MMIO.S1, GP.G2, TEL.G2 of specs/gov_contracts.json).

A path search over the flattened design's bit-level dependency graph: no untrusted host input reaches the
gate, the active-tenant register or the telemetry key except through the workload-declaration register, and no
telemetry register reaches anything but the receipt port and MMIO reads. A planted MMIO path into the gate's
key-lock input (a text mutation of a copy of the top) is found — the check is not vacuous.

The assume-guarantee cut of the composed proof is checked structurally too: every port of cycle_auth_gate that
the gate's port contract names is the very net of the lease core's same-named port, so the contract proved of
the core holds of the gate; a planted glue gate on one of them is found.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from hwgov.contracts.isolation import check_contract_wiring, check_isolation, check_observer
from hwgov.eda.manifest import rtl_top
from hwgov.sim.toolchain import repo_root

CONTRACT_PORTS = (
    "aon_rst_n",
    "cap_compute_en",
    "capabilities_quota_cycles",
    "clk",
    "compute_en",
    "exec_en",
    "fuse_sense",
    "lease_accept",
    "remaining_cycles",
    "rst_n",
    "state_o",
    "tamper_fused",
    "tamper_trip",
    "wl_class",
)


def test_gate_contract_ports_are_the_core_ports() -> None:
    report = check_contract_wiring()
    assert report.named == CONTRACT_PORTS
    assert report.straight, f"not wired straight from u_core: {report.mismatched}"


def test_a_glued_contract_port_is_detected(tmp_path: Path) -> None:
    top = rtl_top("cycle_auth_gate")
    source = (repo_root() / "rtl" / "flexheg" / "cycle_auth_gate.sv").read_text(encoding="utf-8")
    glue = "\n  logic accept_core;\n  assign lease_accept = accept_core | ls_last;"
    planted = source.replace(
        ".lease_accept             (lease_accept),", ".lease_accept             (accept_core),"
    ).replace("assign key_zeroize = key_zero_cmd;", "assign key_zeroize = key_zero_cmd;" + glue)
    assert planted.count("accept_core") == 3
    mutant = tmp_path / "cycle_auth_gate.sv"
    mutant.write_text(planted, encoding="utf-8")
    files = tuple(f if not f.endswith("cycle_auth_gate.sv") else mutant.as_posix() for f in top.files)
    report = check_contract_wiring(dataclasses.replace(top, files=files), work=tmp_path / "work")
    assert report.mismatched == ("lease_accept",)


def test_untrusted_host_reaches_the_gate_only_through_the_declared_class() -> None:
    report = check_isolation()
    assert report.protected_bits > 1_000  # the gate's key, counters, replay window, receiver, tenant tag
    assert report.isolated, f"untrusted inputs reach {report.reached}"


def test_telemetry_is_an_observer() -> None:
    report = check_observer()
    assert report.isolated, f"telemetry registers reach {report.reached}"


def test_a_planted_mmio_path_into_the_gate_is_detected(tmp_path: Path) -> None:
    top = rtl_top("gov_compose_top")
    source = (repo_root() / "rtl" / "integration" / "gov_compose_top.sv").read_text(encoding="utf-8")
    planted = source.replace(".key_lock                 (gp_key_lock),", ".key_lock (gp_key_lock | mmio_we),")
    assert planted != source
    mutant = tmp_path / "gov_compose_top.sv"
    mutant.write_text(planted, encoding="utf-8")
    files = tuple(
        f if not f.endswith("gov_compose_top.sv") else mutant.as_posix() for f in top.files
    )  # absolute path: RtlTop.paths() joins it onto the repository root unchanged
    report = check_isolation(dataclasses.replace(top, files=files), work=tmp_path / "work")
    assert not report.isolated
    assert any(name.startswith("u_gate.") for name in report.reached)


@pytest.mark.parametrize("cut", [(), ("wl_valid_q",)])
def test_without_the_sanctioned_cut_the_declared_class_is_a_path(cut: tuple[str, ...]) -> None:
    """Sanity of the cut itself: the workload declaration is the only host route into the gate."""
    if not cut:
        with pytest.raises(ValueError, match="sanctioned cut"):
            check_isolation(cuts=("no_such_register",))
        return
    report = check_isolation(cuts=cut)  # wl_class_q left uncut: the declared class does reach the quota
    assert not report.isolated
