"""GEMM-laundering / bypass auditor: production designs pass, every vulnerable fixture is flagged.

Adversarial checklist #1 (structural half): injecting arbitrary Q/K/V operands, offloading gradients
or reading intermediate attention activations is structurally unreachable in the AWIC/HWIC netlists,
while the same auditor flags each of those channels in the deliberately vulnerable fixtures.
"""

from __future__ import annotations

from typing import Any

import pytest

from hwgov.audit import AuditPolicy, audit_graph, audit_top, validate_report
from hwgov.audit.netlist import ADDRESS, DATA, Graph

POLICY = AuditPolicy(max_data_egress_bits=4)


def _status(report: dict[str, Any]) -> dict[str, str]:
    return {rule["id"]: rule["status"] for rule in report["rules"]}


@pytest.fixture(scope="module")
def awic_report() -> dict[str, Any]:
    return audit_top("awic_top", POLICY)


def test_awic_production_passes_every_rule(awic_report: dict[str, Any]) -> None:
    assert awic_report["verdict"] == "PASS"
    assert _status(awic_report) == {"R1": "PASS", "R2": "PASS", "R3": "PASS", "R4": "PASS", "R5": "PASS"}
    assert awic_report["egress"]["data_outputs"] == {"out_token": 4}
    tagged = awic_report["netlist"]["tagged"]
    for cls in ("dyn_operand", "dyn_result", "activation", "weight_mem", "token_out", "auth_state"):
        assert tagged.get(cls, 0) > 0, f"no {cls} nets tagged: the audit would be vacuous"


def test_hwic_passes_with_read_only_weights() -> None:
    report = audit_top("hwic_top", POLICY)
    assert report["verdict"] == "PASS"
    r4 = next(r for r in report["rules"] if r["id"] == "R4")
    assert any("hardwired" in f["message"] for f in r4["findings"])


def test_dft_build_is_only_accepted_with_explicit_policy() -> None:
    strict = audit_top("awic_top", POLICY, ("AWIC_DFT_BUILD",))
    assert _status(strict)["R3"] == "FAIL"
    relaxed = audit_top(
        "awic_top", AuditPolicy(max_data_egress_bits=4, allow_test_ports=True), ("AWIC_DFT_BUILD",)
    )
    assert relaxed["verdict"] == "PASS" and _status(relaxed)["R3"] == "INFO"


@pytest.mark.parametrize(
    ("fixture", "policy", "must_fail"),
    [
        ("fx_split_head_partial_sums", POLICY, {"R1", "R2", "R5"}),
        ("fx_debug_score_readout", POLICY, {"R1", "R2", "R3", "R5"}),
        ("fx_writable_k_operand", POLICY, {"R2"}),
        (
            "fx_jtag_tap",
            AuditPolicy(clock_reset_inputs=frozenset({"tck", "trst_n"}), max_data_egress_bits=4),
            {"R1", "R2", "R3", "R5"},
        ),
        ("fx_unauthenticated_weights", POLICY, {"R4"}),
    ],
)
def test_vulnerable_fixtures_are_flagged(fixture: str, policy: AuditPolicy, must_fail: set[str]) -> None:
    report = audit_top(fixture, policy)
    assert report["verdict"] == "FAIL"
    failed = {rid for rid, status in _status(report).items() if status == "FAIL"}
    assert must_fail <= failed, f"{fixture}: expected {must_fail}, got {failed}"
    for rule in report["rules"]:
        if rule["status"] == "FAIL":
            assert rule["findings"], "a failing rule must explain itself"


def test_split_head_finding_names_the_link_and_the_hbm_operand() -> None:
    report = audit_top("fx_split_head_partial_sums", POLICY)
    r1 = next(r for r in report["rules"] if r["id"] == "R1")
    r2 = next(r for r in report["rules"] if r["id"] == "R2")
    assert any("link_tx_data" in f["message"] and "dyn_result" in f["message"] for f in r1["findings"])
    assert any("hbm_k_data" in f["message"] and "k_q" in f["message"] for f in r2["findings"])


def _toy_graph(edge_kind: str) -> Graph:
    """input bit 1 --edge_kind--> bit 2 (dyn_operand) --data--> bit 3 (token_out) --data--> output bit 4."""
    graph = Graph("toy")
    graph.inputs = {"tok": [1]}
    graph.outputs = {"out": [4]}
    graph.add_edge(1, 2, edge_kind)
    graph.add_edge(2, 3, DATA)
    graph.add_edge(3, 4, DATA)
    graph.tagged["dyn_operand"].add(2)
    graph.tagged["token_out"].add(3)
    graph.names.update({1: "tok[0]", 2: "k[0]", 3: "tok_out[0]", 4: "out[0]"})
    return graph


def test_edge_kind_semantics() -> None:
    # A data edge from an input into an operand is injection; an address-only edge is not.
    assert _status(audit_graph(_toy_graph(DATA), POLICY))["R2"] == "FAIL"
    assert _status(audit_graph(_toy_graph(ADDRESS), POLICY))["R2"] == "PASS"
    # Export through the token_out register is the one permitted channel.
    assert _status(audit_graph(_toy_graph(ADDRESS), POLICY))["R1"] == "PASS"


def test_reports_validate_against_schema(awic_report: dict[str, Any]) -> None:
    validate_report(awic_report)
    broken = dict(awic_report)
    broken["verdict"] = "MAYBE"
    with pytest.raises(Exception, match="MAYBE"):
        validate_report(broken)
