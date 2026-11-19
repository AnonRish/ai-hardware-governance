"""Static hardware-graph GEMM-laundering, offload and bypass auditor (HP §4.2-4.3).

Usage: ``python -m hwgov.audit --top awic_top --budget 4 --out reports/audit_awic_top.json``.
"""

from __future__ import annotations

import argparse
import json
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema

from hwgov.audit.netlist import Graph, build_graph, synthesize_netlist
from hwgov.audit.rules import (
    AuditPolicy,
    RuleResult,
    rule_r1_no_export,
    rule_r2_no_injection,
    rule_r3_no_debug,
    rule_r4_authenticated_weights,
    rule_r5_egress,
)
from hwgov.eda.manifest import rtl_top

AUDITOR_VERSION = "1.0.0"

__all__ = ["AUDITOR_VERSION", "AuditPolicy", "audit_graph", "audit_top", "validate_report"]


def _rule_json(rule: RuleResult) -> dict[str, Any]:
    return {
        "id": rule.rule_id,
        "title": rule.title,
        "status": rule.status,
        "findings": [{"message": f.message, "path": f.path} for f in rule.findings],
    }


def audit_graph(graph: Graph, policy: AuditPolicy, defines: tuple[str, ...] = ()) -> dict[str, Any]:
    """Evaluate R1-R5 on a graph and return a schema-valid report dictionary."""
    r5, data_outputs, control_outputs = rule_r5_egress(graph, policy)
    rules = [
        rule_r1_no_export(graph),
        rule_r2_no_injection(graph, policy),
        rule_r3_no_debug(graph, policy),
        rule_r4_authenticated_weights(graph),
        r5,
    ]
    edges = sum(len(v) for v in graph.succ.values())
    nodes = len(set(graph.succ) | set(graph.pred))
    report: dict[str, Any] = {
        "schema": "hwgov.audit/1",
        "design": graph.top,
        "defines": list(defines),
        "tool": {
            "auditor_version": AUDITOR_VERSION,
            "frontend": "yosys proc;flatten;memory_collect;opt_clean",
        },
        "netlist": {
            "cells": graph.cell_count,
            "nodes": nodes,
            "edges": edges,
            "tagged": {cls: len(members) for cls, members in sorted(graph.tagged.items())},
        },
        "rules": [_rule_json(r) for r in rules],
        "egress": {
            "data_output_bits": sum(data_outputs.values()),
            "data_outputs": data_outputs,
            "control_outputs": control_outputs,
            "budget_bits": policy.max_data_egress_bits,
        },
        "verdict": "FAIL" if any(r.status == "FAIL" for r in rules) else "PASS",
    }
    validate_report(report)
    return report


def audit_top(name: str, policy: AuditPolicy, defines: tuple[str, ...] = ()) -> dict[str, Any]:
    """Elaborate an RTL top from the manifest with Yosys and audit it."""
    top = rtl_top(name, defines)
    netlist = synthesize_netlist(top)
    return audit_graph(build_graph(netlist, top.name), policy, defines)


def validate_report(report: dict[str, Any]) -> None:
    schema = json.loads(resources.files("hwgov.audit").joinpath("schema.json").read_text(encoding="utf-8"))
    jsonschema.validate(report, schema)


def main() -> None:
    parser = argparse.ArgumentParser(description="GEMM-laundering / offload / bypass audit of an RTL top")
    parser.add_argument("--top", required=True)
    parser.add_argument("--define", action="append", default=[])
    parser.add_argument("--budget", type=int, default=None, help="max data-carrying output bits per cycle")
    parser.add_argument("--allow-test-ports", action="store_true")
    parser.add_argument("--clock-reset", action="append", default=None)
    parser.add_argument("--out", type=Path, default=None)
    ns = parser.parse_args()
    policy = AuditPolicy(
        clock_reset_inputs=frozenset(ns.clock_reset or ["clk", "rst_n"]),
        max_data_egress_bits=ns.budget,
        allow_test_ports=ns.allow_test_ports,
    )
    report = audit_top(ns.top, policy, tuple(ns.define))
    text = json.dumps(report, indent=2)
    if ns.out:
        ns.out.parent.mkdir(parents=True, exist_ok=True)
        ns.out.write_text(text + "\n", encoding="utf-8")
    print(f"{ns.top}: {report['verdict']}")  # noqa: T201 - CLI output
    for rule in report["rules"]:
        print(f"  {rule['id']} {rule['status']:4s} {rule['title']}")  # noqa: T201 - CLI output
        for finding in rule["findings"][:3]:
            print(f"       - {finding['message']}")  # noqa: T201 - CLI output
    raise SystemExit(0 if report["verdict"] == "PASS" else 1)
