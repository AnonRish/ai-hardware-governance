# AI Hardware Governance — Reference Hardware & Verification Repository

Open reference designs, simulations and formal proofs for **defensive AI-hardware governance**: weight-
authenticated inference-only accelerators, FlexHEG-style guarantee processors, datacenter verification
boundaries and compute accounting, derived from four public documents in `docs/`:

| Key | Document |
|---|---|
| HP | *The Feasibility of a Hardwired Pause of Frontier AI Training* (Oct 2026) |
| A27 | *AI 2027* |
| A40 | *AI 2040 — Plan A* |
| MIRI | *Mechanisms to Verify International Agreements About AI Development* (Nov 2024) |

> **Honesty & verification boundary.** Nothing in this repository is tapeout-ready, nation-state
> tamper-proof or physically verified. Results are what the listed tools reported on this host — RTL
> simulation and formal proofs of *models*, software tests, CAD/schematic rule checks. Every artifact
> carries one of the status tags below; see `VERIFICATION_REPORT.md` for the exact commands and counts and
> `THREAT_MODEL_AND_ASSUMPTIONS.md` for what the results do and do not show.

| Tag | Meaning |
|---|---|
| `[VERIFIED_IN_TOOL]` | executed here; the tool's own output reported success |
| `[SYNTAX_CHECKED_ONLY]` | parsed / linted, not executed |
| `[UNEXECUTED_OFFLINE]` | written but not run (required tool or platform unavailable here) |
| `[DRAFT_REQUIRES_EE_ME_REVIEW]` | mechanical / electrical drafts (`DRAFT_REQUIRES_EE_ME_AND_SECURITY_LAB_REVIEW` in files) |
| `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` | claims only a fab, a hardware lab or a red team can establish |

## Scope

Strictly defensive: hardware governance, cryptographic compliance verification, anti-tamper protection,
dataflow isolation, and workload-classification / anomaly-detection pipelines over aggregate telemetry. The
repository contains no offensive tooling, exploit payloads, side-channel key-extraction code or biological
designs.

## Modules

| Module | What | Where |
|---|---|---|
| 1 — AWIC / HWIC | Authenticated-Weight Inference-only Chip (SHA-256 weight lock, HMAC batch gate driven by a CPU-TEE classifier, fixed attention datapath, no debug ports); hard-wired-weight generator (HWIC/MSIC); static GEMM-laundering auditor (JSON reports); residual-training-capacity estimator | `rtl/awic`, `rtl/hwic`, `rtl/common`, `src/hwgov/{awic,msic,audit}`, `reports/audit_*.json` |
| 2 — FlexHEG | Fail-closed zeroization FSM and OTP anti-rollback counter (RTL); `no_std` Rust guarantee-processor firmware (attestation, PUF-derived keys, quorum heartbeats, FLOP licences, snapshots, location responses, window tickets); OpenSCAD and KiCad drafts | `rtl/flexheg`, `firmware/flexheg`, `cad/` |
| 3 — Datacenter boundary | Router + sealed payloads + network tap + commit-reveal sampling + secure recomputation; bottlenecked single-layer inference; pod interconnect shaper (RTL + twin + formal); `tc`/eBPF gateway with a natively tested C core; MIRI bandwidth calculator; ≤ 1 MB/s transparency exporter; workload-signature telemetry and power/FLOP reconciliation | `rtl/interconnect`, `netgw/`, `src/hwgov/{router,recompute,beacon,interconnect,transparency,telemetry}` |
| 4 — Location, fab, ledger | Latency-based location attestation; signed wafer logs + sampling; HP compute ledger (thresholds, discounts, headroom, census, φ caps, recomputation); certified init / data order / training transcripts; multi-GPU TEE chain; escrow; PoW validator | `src/hwgov/{location,fab,ledger,training_proofs,tee_chain,escrow,pow}` |

Design and wire formats: `ARCHITECTURE.md`. Progress: `TASKS.md`. Dossier: `EXECUTIVE_BRIEF.md`,
`THREAT_MODEL_AND_ASSUMPTIONS.md`, `VERIFICATION_REPORT.md` (exact commands, counts, status matrix),
`FOUNDRY_AND_LAB_HANDOFF.md`, and the red-team log `reports/redteam_findings.md`.

## Layout

```
rtl/            SystemVerilog (common crypto, AWIC, generated HWIC, FlexHEG, interconnect, audit fixtures)
formal/         SymbiYosys jobs (prove = k-induction, cover = reachability)
src/hwgov/      Python reference implementations, EDA drivers, gate runner
firmware/       Rust crate `flexheg-fw` (no_std core + `flexheg-sim` host binary)
netgw/          gateway C core (tb_core.h), eBPF program, native tests
cad/            OpenSCAD and KiCad drafts (all tagged DRAFT_REQUIRES_EE_ME_AND_SECURITY_LAB_REVIEW)
tests/          pytest suites per module (unit, adversarial negatives, RTL co-simulation, firmware harness)
tools/          verify.py gate runner entry point; z3shim (SMT-LIB2 adapter for libz3)
models/         toy reference weights (toy_v1) and manifest
reports/        auditor JSON, gate results (gate1/2.json|md), logs
docs/           source documents
```

## Running

The toolchain used and its substitutions (slang via pyslang instead of Verilator, YoWASP Yosys/SBY,
CXXRTL + MSVC instead of Icarus, libz3 via `tools/z3shim`) are listed in `VERIFICATION_REPORT.md` §1 and
`ARCHITECTURE.md` §1. With the project virtual environment active:

```
python tools/verify.py --gate 1                 # lint, synthesis, type checks, cargo, MSVC C, CAD checks
python tools/verify.py --gate 2                 # pytest (incl. RTL co-sim), cargo test, C self-test, SBY, checklist
python tools/verify.py --gate 2 --skip-formal   # without the (long) SymbiYosys runs
python -m pytest tests/m3_boundary -q           # one module's tests
```

Results are written to `reports/gate1.{json,md}`, `reports/gate2.{json,md}` and `reports/logs/`.

## License

Apache-2.0 (`LICENSE`).
