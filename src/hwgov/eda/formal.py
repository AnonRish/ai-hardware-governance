"""SymbiYosys formal runs (BMC / k-induction proofs and cover reachability) for the RTL.

Each job is an ``.sby`` file in ``formal/`` with ``prove`` (k-induction at production parameters)
and usually ``cover`` (reachability witnesses at reduced parameters, to show properties are not
vacuous). The solver is libz3 behind ``tools/z3shim`` (the z3 wheel has no CLI binary).
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from hwgov.sim.toolchain import Toolchain, repo_root


@dataclass(frozen=True)
class FormalJob:
    name: str
    tasks: tuple[str, ...]
    claim: str


FORMAL_JOBS: tuple[FormalJob, ...] = (
    FormalJob("awic_weight_auth", ("prove", "cover"), "AWIC weight-lock FSM"),
    FormalJob("awic_batch_gate", ("prove", "cover"), "classifier-signature / batch authorization gate"),
    FormalJob("awic_core", ("prove", "cover"), "zero-intermediate-exposure invariants (core + attention)"),
    FormalJob("awic_top", ("prove",), "chip-level command rejection and egress invariants"),
    FormalJob("flexheg_zeroize_fsm", ("prove", "cover"), "FlexHEG fail-closed zeroization FSM"),
    FormalJob("monotonic_counter", ("prove", "cover"), "monotonic anti-rollback counter"),
    FormalJob("pod_rate_limiter", ("prove", "cover"), "pod interconnect policer + unidirectional mode"),
    FormalJob(
        "cycle_lease_core",
        ("prove", "cover"),
        "Annex C lease core: (a) exact-cycle stall, (b) irreversible fuse, (c) no replay, (d) quota/mask/"
        "lag, and the gate's port contract (asserted)",
    ),
    FormalJob(
        "cycle_auth_gate",
        ("prove", "cover"),
        "Annex C gate key register GATE.Gkey: K_gate changes only via the key bus in KEYLOAD or zeroization",
    ),
    FormalJob(
        "acg1_receiver",
        ("prove", "cover"),
        "ACG1 receiver: a reported tag match is a match with this message's own completed MAC",
    ),
    FormalJob(
        "vcad_meter",
        ("prove", "cover"),
        "VCAD meters: (e) whole-chip idle rule, monotonic, no wrap, partition sum(active)+idle <= total",
    ),
    FormalJob(
        "link_latency_floor",
        ("prove", "cover"),
        "MIRI26 VII.4(a) latency floor: every word leaves exactly `delay` cycles after entry, never earlier",
    ),
    FormalJob(
        "op_limits_gate",
        ("prove", "prove_rate", "cover"),
        "MIRI26 VII.3 power-off + VII.4 precision/rate caps",
    ),
    FormalJob(
        "guaranteeable_mem_ctrl",
        ("prove", "cover"),
        "Guaranteeable Memory GM.G1-G7: zeroization before reassignment, owner-only access, tamper, resets",
    ),
    FormalJob(
        "conf_net_logger",
        ("prove", "cover"),
        "Network logger LOG.G1-G5: log before release, integrity, tamper, no payload on the log port",
    ),
    FormalJob(
        "act_tile",
        ("prove", "cover"),
        "Activity counters: gate dominance, partition, event bounds, monotonic, no wrap, safe clock gating",
    ),
    FormalJob(
        "verif_native_tile",
        ("prove", "cover"),
        "Verification-native tile: tenant isolation (ghost owners), exec_en / tamper gating, fixed order",
    ),
    FormalJob(
        "gov_compose",
        ("prove", "cover"),
        "Composed boundary SYS.C1-C3: gate as its proved port contract, real memory controller and logger, "
        "discharged assumptions, non-vacuous covers",
    ),
)

_DONE = re.compile(r"DONE \((\w+), rc=(\d+)\)")


@dataclass
class FormalResult:
    job: str
    task: str
    status: str  # PASS | FAIL | ERROR | UNKNOWN | TIMEOUT
    seconds: float
    summary: list[str]
    workdir: str


def run_sby(job: FormalJob, task: str, timeout_s: int = 3600) -> FormalResult:
    """Run one SBY task and return its verdict (never raises on a failing proof)."""
    tools = Toolchain.discover()
    root = repo_root()
    sby_file = root / "formal" / f"{job.name}.sby"
    workdir = root / "build" / "formal" / f"{job.name}_{task}"
    env = dict(os.environ)
    env["PATH"] = str(Path(tools.yosys).parent) + os.pathsep + env.get("PATH", "")
    args = [
        str(tools.sby),
        "-f",
        "-d",
        str(workdir),
        "--yosys",
        str(tools.yosys),
        "--smtbmc",
        str(tools.smtbmc),
        "--witness",
        str(tools.witness),
        str(sby_file),
        task,
    ]
    started = time.monotonic()
    try:
        proc = subprocess.run(  # noqa: S603 - fixed toolchain executables
            args, cwd=sby_file.parent, capture_output=True, text=True, check=False, env=env, timeout=timeout_s
        )
    except subprocess.TimeoutExpired:
        return FormalResult(job.name, task, "TIMEOUT", time.monotonic() - started, [], str(workdir))
    elapsed = time.monotonic() - started
    output = proc.stdout + proc.stderr
    status = "UNKNOWN"
    for match in _DONE.finditer(output):
        status = match.group(1).upper()
    summary = [line.split("] ", 1)[-1] for line in output.splitlines() if "summary:" in line]
    if status == "UNKNOWN" and proc.returncode != 0:
        status = "ERROR"
        summary = output.splitlines()[-25:]
    return FormalResult(job.name, task, status, elapsed, summary, str(workdir))


def main() -> None:
    import argparse  # noqa: PLC0415 - CLI-only import

    parser = argparse.ArgumentParser(description="Run SymbiYosys jobs (job or job:task; default all)")
    parser.add_argument("selection", nargs="*")
    ns = parser.parse_args()
    wanted = set(ns.selection)
    for job in FORMAL_JOBS:
        for task in job.tasks:
            if wanted and job.name not in wanted and f"{job.name}:{task}" not in wanted:
                continue
            result = run_sby(job, task)
            print(f"{job.name}:{task} -> {result.status} ({result.seconds:.0f}s)", flush=True)  # noqa: T201 - CLI output
            for line in result.summary[-4:]:
                print(f"    {line[-180:]}", flush=True)  # noqa: T201 - CLI output


if __name__ == "__main__":
    main()
