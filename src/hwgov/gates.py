"""Gate runner for the triple-check protocol (ARCHITECTURE.md §8); entry point ``tools/verify.py``.

Gate 1 — build / lint / synthesis / CAD cleanliness (0 errors, 0 warnings): slang -Weverything on every RTL
top, Yosys generic + Xilinx 7-series synthesis, ruff check, ruff format --check, mypy --strict, cargo build
(std + no_std) / clippy -D warnings / fmt --check, MSVC /W4 /WX for the gateway C core, OpenSCAD
--hardwarnings renders + STL validation, kicad-cli ERC + netlist match.

Gate 2 — simulation, formal and adversarial negatives: pytest (all suites, JUnit XML), cargo test, the native
C self-test, every SymbiYosys task, and the adversarial checklist 1-9 mapped onto the observed results.

Writes ``reports/gate<N>.json`` (command, exit status, parsed counts, duration, UTC timestamp per check) and
``reports/gate<N>.md``; full tool output goes to ``reports/logs/``. A check is PASS only when the tool's own
output says so — nothing is inferred or carried over from earlier runs.
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

from hwgov.cad.kicad import erc
from hwgov.cad.kicad_designs import DESIGNS
from hwgov.cad.openscad import EXPECTED_SHELLS, SCAD_MODELS, render
from hwgov.eda.formal import FORMAL_JOBS, FormalJob, run_sby
from hwgov.eda.lint import slang_lint
from hwgov.eda.manifest import AUDIT_FIXTURES, HWIC_GENERATED, RTL_TOPS
from hwgov.eda.synth import Profile, yosys_synth
from hwgov.sim.toolchain import compile_c, repo_root

ROOT = repo_root()
REPORTS = ROOT / "reports"
LOGS = REPORTS / "logs"
FIRMWARE = ROOT / "firmware" / "flexheg"
NETGW = ROOT / "netgw"
PY = sys.executable
TB_EXPORTS = ["hwgov_tb_config_init", "hwgov_tb_state_init", "hwgov_tb_admit"]

Outcome = tuple[bool, str, dict[str, object], str]  # ok, one-line summary, parsed details, full log
TestRef = tuple[str, str]  # (JUnit classname, test function)

_M1, _M2, _M3, _M4 = "tests.m1_awic", "tests.m2_flexheg", "tests.m3_boundary", "tests.m4_location_fab_ledger"

# Adversarial checklist (user specification, items 1-9) -> tests and SBY tasks that must all pass.
ADVERSARIAL: dict[int, tuple[str, list[TestRef], list[str]]] = {
    1: (
        "Arbitrary Q/K/V injection, gradient offload or activation readout is rejected or unreachable",
        [
            (f"{_M1}.test_rtl_awic", "test_illegal_opcodes_rejected_without_side_effects"),
            (f"{_M1}.test_rtl_awic", "test_out_token_is_zero_unless_valid"),
            (f"{_M1}.test_rtl_awic", "test_production_build_has_no_test_port"),
            (f"{_M1}.test_audit", "test_awic_production_passes_every_rule"),
            (f"{_M1}.test_audit", "test_vulnerable_fixtures_are_flagged"),
            (
                f"{_M1}.test_classifier_and_capacity",
                "test_authenticated_awic_has_negligible_residual_capacity",
            ),
            (f"{_M1}.test_hwic", "test_hwic_has_no_weight_load_path"),
        ],
        ["awic_core:prove", "awic_top:prove"],
    ),
    2: (
        "A single flipped weight bit fails hash authentication and locks the AWIC core",
        [
            (f"{_M1}.test_rtl_awic", "test_single_bit_weight_tamper_locks_core"),
            (f"{_M1}.test_rtl_awic", "test_wrong_length_image_locks"),
            (f"{_M1}.test_rtl_awic", "test_dft_test_mode_wipes_and_locks"),
        ],
        ["awic_weight_auth:prove", "awic_weight_auth:cover"],
    ),
    3: (
        "Missed quorum heartbeats or tamper trips force key zeroization / fail-closed bricking",
        [
            (f"{_M2}.test_rtl_flexheg", "test_missed_heartbeat_quorum_bricks_and_zeroizes"),
            (f"{_M2}.test_rtl_flexheg", "test_any_tamper_trip_drops_interlock_same_cycle"),
            (f"{_M2}.test_rtl_flexheg", "test_burned_brick_fuse_survives_power_cycle"),
            (f"{_M2}.test_firmware", "test_missed_heartbeat_quorum_bricks_and_zeroizes"),
            (f"{_M2}.test_firmware", "test_tamper_and_power_trips_brick"),
            (f"{_M2}.test_firmware", "test_heartbeat_requires_every_authority"),
            (f"{_M2}.test_firmware", "test_clock_moving_backwards_bricks"),
        ],
        ["flexheg_zeroize_fsm:prove", "flexheg_zeroize_fsm:cover"],
    ),
    4: (
        "Altered outputs / bypassed workloads are caught by recomputation and power/FLOP reconciliation",
        [
            (f"{_M3}.test_router_recompute", "test_altered_outputs_are_detected_deterministically"),
            (f"{_M3}.test_router_recompute", "test_surrogate_bypass_is_detected"),
            (f"{_M3}.test_router_recompute", "test_oracle_abuse_and_unreported_inference_are_detected"),
            (f"{_M3}.test_telemetry", "test_power_reconciliation_flags_hidden_load_and_under_reporting"),
            (f"{_M3}.test_telemetry", "test_flop_reconciliation_flags_undeclared_compute"),
        ],
        [],
    ),
    5: (
        "Firmware rollback and expired/replayed FLOP licences are rejected",
        [
            (f"{_M2}.test_firmware", "test_secure_boot_refuses_rolled_back_firmware"),
            (f"{_M2}.test_firmware", "test_firmware_rollback_rejected_by_monotonic_counter"),
            (f"{_M2}.test_firmware", "test_license_rejections"),
            (f"{_M2}.test_rtl_flexheg", "test_versions_advance_and_rollback_is_rejected"),
            (f"{_M2}.test_rtl_flexheg", "test_fuses_survive_reset_and_cannot_heal"),
        ],
        ["monotonic_counter:prove", "monotonic_counter:cover"],
    ),
    6: (
        "Bypassing the CPU-TEE classifier signature gate leaves the AWIC pipeline stalled",
        [
            (f"{_M1}.test_rtl_awic", "test_bad_tag_stalls_pipeline"),
            (f"{_M1}.test_rtl_awic", "test_ticket_under_wrong_key_rejected"),
            (f"{_M1}.test_rtl_awic", "test_ticket_is_bound_to_prompt"),
            (f"{_M1}.test_rtl_awic", "test_replayed_ticket_rejected"),
            (f"{_M1}.test_hwic", "test_hwic_still_requires_batch_authorization"),
            (
                f"{_M1}.test_classifier_and_capacity",
                "test_signature_does_not_transfer_between_batches_or_contexts",
            ),
            (f"{_M2}.test_firmware", "test_batch_authorization_rejections"),
        ],
        ["awic_batch_gate:prove", "awic_batch_gate:cover"],
    ),
    7: (
        "Reverse traffic fails in unidirectional mode; DiLoCo/CocktailSGD sync is throttled and alarmed",
        [
            (f"{_M3}.test_rtl_limiter", "test_unidirectional_mode_blocks_reverse_gradients"),
            (f"{_M3}.test_rtl_limiter", "test_training_sync_is_shaped_to_the_cap_and_alarmed"),
            (f"{_M3}.test_rtl_limiter", "test_window_needs_auth_and_spacing_and_reset_cannot_rearm"),
            (f"{_M3}.test_rtl_limiter", "test_randomized_cosim_matches_twin"),
        ],
        ["pod_rate_limiter:prove", "pod_rate_limiter:cover"],
    ),
    8: (
        "Spoofed inference telemetry (50 % duty training, omitted recomputation FLOPs) raises alerts",
        [
            (f"{_M3}.test_telemetry", "test_throttled_training_is_flagged"),
            (f"{_M3}.test_telemetry", "test_jittered_and_desynchronised_training_is_flagged"),
            (f"{_M3}.test_telemetry", "test_detection_does_not_hinge_on_network_or_synchrony"),
            (f"{_M4}.test_ledger", "test_recomputation_accounting"),
        ],
        [],
    ),
    9: (
        "Split-run training with non-certified initialisation fails the Proof-of-Training-Transcript check",
        [
            (f"{_M4}.test_training_proofs", "test_split_run_continuing_previous_weights_is_detected"),
            (f"{_M4}.test_training_proofs", "test_split_run_continuing_previous_data_order_is_detected"),
            (f"{_M4}.test_training_proofs", "test_spliced_weights_mid_run_fail_the_segment_rerun"),
        ],
        [],
    ),
}


@dataclass
class CheckResult:
    gate: int
    name: str
    command: str
    status: str  # PASS | FAIL | ERROR
    summary: str
    seconds: float
    started_utc: str
    details: dict[str, object] = field(default_factory=dict)
    log: str = ""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _run(cmd: list[str], cwd: Path = ROOT, timeout: int = 7200) -> tuple[int, str]:
    proc = subprocess.run(  # noqa: S603 - fixed tool invocations assembled in this module
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout + proc.stderr


def _write_log(name: str, text: str) -> str:
    LOGS.mkdir(parents=True, exist_ok=True)
    path = LOGS / f"{name}.log"
    path.write_text(text, encoding="utf-8")
    return path.relative_to(ROOT).as_posix()


def timed(gate: int, name: str, command: str, body: Callable[[], Outcome]) -> CheckResult:
    """Run one check; an exception is recorded as ERROR (never as a pass)."""
    started, t0 = _now(), time.monotonic()
    try:
        ok, summary, details, log = body()
        status = "PASS" if ok else "FAIL"
    except Exception as exc:  # every failure mode is recorded, never propagated
        summary, details, log, status = f"{type(exc).__name__}: {exc}", {}, repr(exc), "ERROR"
    result = CheckResult(
        gate, name, command, status, summary, round(time.monotonic() - t0, 1), started, details
    )
    result.log = _write_log(f"gate{gate}_{name}", log)
    print(f"[gate {gate}] {name:28s} {status:5s} {summary}", flush=True)  # noqa: T201 - progress output
    return result


def cargo_warnings(output: str) -> int:
    return sum(1 for line in output.splitlines() if line.startswith("warning:") and "generated" not in line)


# ---------------------------------------------------------------------------------------------- gate 1


def check_slang() -> Outcome:
    rows: list[dict[str, object]] = []
    log: list[str] = []
    errors = warnings = 0
    for top in (*RTL_TOPS, *HWIC_GENERATED, *AUDIT_FIXTURES):
        rep = slang_lint(top)
        errors, warnings = errors + rep.errors, warnings + rep.warnings
        rows.append(
            {"top": top.name, "defines": list(top.defines), "errors": rep.errors, "warnings": rep.warnings}
        )
        log.append(f"== {top.name} {list(top.defines)}\n{rep.output}")
    summary = f"{len(rows)} tops, {errors} errors, {warnings} warnings"
    return errors == warnings == 0, summary, {"tops": rows}, "\n".join(log)


def check_synth(profile: Profile) -> Outcome:
    rows: list[dict[str, object]] = []
    log: list[str] = []
    failing = warnings = 0
    for top in (*RTL_TOPS, *HWIC_GENERATED):
        if not (top.synth_xilinx if profile == "xilinx" else top.synth_generic):
            continue
        rep = yosys_synth(top, profile)
        failing += int(not rep.clean)
        warnings += len(rep.warnings)
        rows.append(
            {
                "top": top.name,
                "defines": list(top.defines),
                "ok": rep.ok,
                "warnings": len(rep.warnings),
                "cells": rep.cells.get("cells", 0),
                "error": rep.error,
            }
        )
        log.append(
            f"== {top.name} {list(top.defines)} ok={rep.ok} log={rep.log_path}\n" + "\n".join(rep.warnings)
        )
    return (
        failing == 0,
        f"{len(rows)} tops, {failing} failing, {warnings} warnings",
        {"tops": rows},
        "\n".join(log),
    )


def check_command(
    cmd: list[str], cwd: Path = ROOT, clean: Callable[[int, str], bool] | None = None
) -> Outcome:
    rc, out = _run(cmd, cwd)
    ok = clean(rc, out) if clean else rc == 0
    tail = out.strip().splitlines()[-1] if out.strip() else ""
    return ok, f"rc={rc}; {tail[:110]}", {"returncode": rc}, out


def check_cargo(args: list[str]) -> Outcome:
    rc, out = _run(["cargo", *args], FIRMWARE)
    warnings = cargo_warnings(out)
    return (
        rc == 0 and warnings == 0,
        f"rc={rc}; {warnings} warnings",
        {"returncode": rc, "warnings": warnings},
        out,
    )


_MYPY_OK = re.compile(r"Success: no issues found in (\d+) source files")


def check_mypy() -> Outcome:
    rc, out = _run([PY, "-m", "mypy", "src", "tests", "tools/verify.py"])
    match = _MYPY_OK.search(out)
    files = int(match.group(1)) if match else -1
    return (
        rc == 0 and match is not None,
        f"rc={rc}; {files} files clean",
        {"returncode": rc, "files": files},
        out,
    )


def check_msvc() -> Outcome:
    build = ROOT / "build" / "netgw"
    exe = compile_c([NETGW / "test_tb_core.c"], [NETGW], build / "test_tb_core.exe")
    dll = compile_c([NETGW / "tb_dll.c"], [NETGW], build / "tb_core.dll", shared=True, exports=TB_EXPORTS)
    warnings = exe.warning_count + dll.warning_count
    return (
        warnings == 0,
        f"2 translation units, {warnings} warnings",
        {"warnings": warnings},
        exe.diagnostics + dll.diagnostics,
    )


def check_openscad() -> Outcome:
    rows: list[dict[str, object]] = []
    log: list[str] = []
    good = 0
    for model in SCAD_MODELS:
        res = render(model)
        shells = res.stl.shells if res.stl else -1
        ok = res.returncode == 0 and not res.warnings and res.stl is not None and res.stl.ok
        ok = ok and shells == EXPECTED_SHELLS[model]
        good += int(ok)
        rows.append(
            {"model": model, "returncode": res.returncode, "warnings": len(res.warnings), "shells": shells}
        )
        log.append(f"== {model}\n{res.log}")
    return (
        good == len(rows),
        f"{good}/{len(rows)} models render cleanly as valid solids",
        {"models": rows},
        "\n".join(log),
    )


def check_kicad() -> Outcome:
    rows: list[dict[str, object]] = []
    log: list[str] = []
    violations = good = 0
    for design in DESIGNS:
        res = erc(design)
        violations += len(res.violations)
        good += int(
            res.returncode == 0 and not res.violations and res.netlist_ok and not res.connectivity_mismatches
        )
        rows.append(
            {
                "design": res.design,
                "returncode": res.returncode,
                "violations": len(res.violations),
                "nets": res.nets,
                "netlist_ok": res.netlist_ok,
            }
        )
        log.append(f"== {res.design}\n{res.log}")
    summary = f"{good}/{len(rows)} schematics clean, {violations} ERC violations"
    return good == len(rows), summary, {"designs": rows}, "\n".join(log)


def gate1_checks() -> list[tuple[str, str, Callable[[], Outcome]]]:
    return [
        ("slang", "pyslang -Weverything (hwgov.eda.lint) on every RTL top", check_slang),
        ("yosys_generic", "yowasp-yosys synth + check -assert + no-latch", lambda: check_synth("generic")),
        ("yosys_xilinx", "yowasp-yosys synth_xilinx -family xc7", lambda: check_synth("xilinx")),
        (
            "ruff_check",
            "python -m ruff check src tests tools",
            lambda: check_command([PY, "-m", "ruff", "check", "src", "tests", "tools"]),
        ),
        (
            "ruff_format",
            "python -m ruff format --check src tests tools",
            lambda: check_command([PY, "-m", "ruff", "format", "--check", "src", "tests", "tools"]),
        ),
        ("mypy", "python -m mypy src tests tools/verify.py", check_mypy),
        ("cargo_build", "cargo build --release", lambda: check_cargo(["build", "--release"])),
        (
            "cargo_build_no_std",
            "cargo build --release --no-default-features --lib",
            lambda: check_cargo(["build", "--release", "--no-default-features", "--lib"]),
        ),
        (
            "cargo_clippy",
            "cargo clippy --all-targets -- -D warnings",
            lambda: check_cargo(["clippy", "--all-targets", "--", "-D", "warnings"]),
        ),
        ("cargo_fmt", "cargo fmt --check", lambda: check_cargo(["fmt", "--check"])),
        ("msvc_c", "cl /std:c11 /W4 /WX netgw/test_tb_core.c netgw/tb_dll.c", check_msvc),
        ("openscad", "openscad --hardwarnings -o <model>.stl + STL validator", check_openscad),
        ("kicad_erc", "kicad-cli sch erc --severity-all + netlist export/compare", check_kicad),
    ]


# ---------------------------------------------------------------------------------------------- gate 2


def parse_junit(path: Path) -> tuple[dict[str, int], dict[TestRef, list[str]]]:
    """Totals and per-(classname, function) outcomes from a pytest JUnit XML file."""
    root = ET.parse(path).getroot()  # noqa: S314 - our own pytest output, not untrusted XML
    totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    outcomes: dict[TestRef, list[str]] = {}
    kinds = {
        "failure": ("failed", "failures"),
        "error": ("error", "errors"),
        "skipped": ("skipped", "skipped"),
    }
    for case in root.iter("testcase"):
        totals["tests"] += 1
        outcome = "passed"
        for child in case:
            if child.tag in kinds:
                outcome, bucket = kinds[child.tag]
                totals[bucket] += 1
        key = (case.get("classname", ""), case.get("name", "").split("[")[0])
        outcomes.setdefault(key, []).append(outcome)
    return totals, outcomes


@dataclass
class Gate2State:
    outcomes: dict[TestRef, list[str]] = field(default_factory=dict)
    sby: dict[str, str] = field(default_factory=dict)


def check_pytest(state: Gate2State) -> Outcome:
    junit = REPORTS / "pytest-junit.xml"
    rc, out = _run(
        [PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={junit}"], timeout=14_400
    )
    totals, found = parse_junit(junit)
    state.outcomes.update(found)
    passed = totals["tests"] - totals["failures"] - totals["errors"] - totals["skipped"]
    failures, errors, skipped = totals["failures"], totals["errors"], totals["skipped"]
    summary = f"{passed} passed, {failures} failed, {errors} errors, {skipped} skipped"
    return rc == 0 and totals["failures"] == totals["errors"] == 0, summary, dict(totals), out


def check_cargo_test() -> Outcome:
    rc, out = _run(["cargo", "test", "--release"], FIRMWARE)
    counts = re.findall(r"test result: \w+\. (\d+) passed; (\d+) failed", out)
    passed, failed = sum(int(p) for p, _ in counts), sum(int(f) for _, f in counts)
    return (
        rc == 0 and failed == 0,
        f"{passed} passed, {failed} failed",
        {"passed": passed, "failed": failed},
        out,
    )


def check_native_c() -> Outcome:
    exe = compile_c([NETGW / "test_tb_core.c"], [NETGW], ROOT / "build" / "netgw" / "test_tb_core.exe")
    rc, out = _run([str(exe.output)])
    match = re.search(r"TB_CORE_TESTS passed=(\d+) failed=(\d+)", out)
    passed, failed = (int(match.group(1)), int(match.group(2))) if match else (0, -1)
    return (
        rc == 0 and failed == 0,
        f"{passed} passed, {failed} failed",
        {"passed": passed, "failed": failed},
        out,
    )


def check_formal(job: FormalJob, task: str, state: Gate2State) -> Outcome:
    res = run_sby(job, task)
    state.sby[f"{res.job}:{res.task}"] = res.status
    return (
        res.status == "PASS",
        f"{res.status} ({res.seconds:.0f} s)",
        {"workdir": res.workdir},
        "\n".join(res.summary),
    )


def check_adversarial(state: Gate2State) -> Outcome:
    rows: list[dict[str, object]] = []
    lines: list[str] = []
    covered = 0
    for item, (claim, tests, proofs) in sorted(ADVERSARIAL.items()):
        test_states = {f"{m}::{f}": state.outcomes.get((m, f), ["missing"]) for m, f in tests}
        proof_states = {p: state.sby.get(p, "missing") for p in proofs}
        ok = all(all(o == "passed" for o in s) for s in test_states.values())
        ok = ok and all(v == "PASS" for v in proof_states.values())
        covered += int(ok)
        cases = sum(len(s) for s in test_states.values())
        rows.append({"item": item, "claim": claim, "ok": ok, "tests": test_states, "proofs": proof_states})
        lines.append(
            f"{item}. {'PASS' if ok else 'FAIL'} - {claim} ({cases} test cases, {len(proofs)} proofs)"
        )
    return (
        covered == len(ADVERSARIAL),
        f"{covered}/9 items covered by passing tests/proofs",
        {"items": rows},
        "\n".join(lines),
    )


def run_gate2(skip_formal: bool, formal_only: bool) -> list[CheckResult]:
    state = Gate2State()
    results: list[CheckResult] = []
    if not formal_only:
        results.append(
            timed(
                2,
                "pytest",
                "python -m pytest -q --junitxml reports/pytest-junit.xml",
                lambda: check_pytest(state),
            )
        )
        results.append(timed(2, "cargo_test", "cargo test --release", check_cargo_test))
        results.append(timed(2, "native_tb_core", "build/netgw/test_tb_core.exe", check_native_c))
    if not skip_formal:
        for job in FORMAL_JOBS:
            for task in job.tasks:
                results.append(
                    timed(
                        2,
                        f"sby_{job.name}_{task}",
                        f"sby -f formal/{job.name}.sby {task}",
                        partial(check_formal, job, task, state),
                    )
                )
    if not formal_only and not skip_formal:
        results.append(
            timed(
                2,
                "adversarial_1_9",
                "map items 1-9 onto JUnit + SBY results",
                lambda: check_adversarial(state),
            )
        )
    return results


# ---------------------------------------------------------------------------------------------- output


def toolchain_versions() -> dict[str, str]:
    versions = {"python": platform.python_version(), "platform": platform.platform()}
    for name, cmd in {"cargo": ["cargo", "--version"], "rustc": ["rustc", "--version"]}.items():
        try:
            versions[name] = _run(cmd, timeout=120)[1].strip()
        except OSError as exc:
            versions[name] = f"unavailable: {exc}"
    return versions


def write_reports(gate: int, results: list[CheckResult], environment: Mapping[str, str]) -> None:
    REPORTS.mkdir(exist_ok=True)
    generated = _now()
    doc = {
        "gate": gate,
        "generated_utc": generated,
        "environment": dict(environment),
        "checks": [asdict(r) for r in results],
    }
    (REPORTS / f"gate{gate}.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
    lines = [
        f"# Gate {gate} results",
        "",
        f"Generated {generated} by `python tools/verify.py --gate {gate}`. Status values come from the",
        f"tools' own output; full logs are in `reports/logs/`, parsed counts in `reports/gate{gate}.json`.",
        "",
        "| Check | Command | Status | Observed | Seconds |",
        "|---|---|---|---|---|",
    ]
    lines += [f"| {r.name} | `{r.command}` | {r.status} | {r.summary} | {r.seconds} |" for r in results]
    (REPORTS / f"gate{gate}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Gate 1 or Gate 2 of the verification protocol")
    parser.add_argument("--gate", type=int, choices=(1, 2), required=True)
    parser.add_argument("--only", default="", help="comma-separated Gate 1 check names")
    parser.add_argument("--skip-formal", action="store_true")
    parser.add_argument("--formal-only", action="store_true")
    args = parser.parse_args(argv)
    environment = toolchain_versions()
    if args.gate == 1:
        wanted = {n for n in args.only.split(",") if n}
        results = [timed(1, n, c, b) for n, c, b in gate1_checks() if not wanted or n in wanted]
    else:
        results = run_gate2(args.skip_formal, args.formal_only)
    write_reports(args.gate, results, environment)
    failed = [r.name for r in results if r.status != "PASS"]
    verdict = f"gate {args.gate}: {len(results) - len(failed)}/{len(results)} checks PASS"
    print(verdict + (f"; failing: {failed}" if failed else ""))  # noqa: T201 - CLI output
    return 0 if not failed else 1
