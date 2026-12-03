# AI Hardware Governance — Reference Hardware & Verification Repository

Open reference designs, simulations and formal proofs for **defensive AI-hardware governance**: weight-
authenticated inference-only accelerators, FlexHEG-style guarantee processors, clock-cycle-bound compute
authorizations, datacenter verification boundaries, treaty registries and verified compute accounting,
derived from seven public sources (PDFs in `docs/`; the web sources are cached with provenance in
`docs/fetched/`):

| Key | Document |
|---|---|
| HP | *The Feasibility of a Hardwired Pause of Frontier AI Training* (Oct 2026) |
| A27 | *AI 2027* |
| A40 | *AI 2040 — Plan A* |
| MIRI | *Mechanisms to Verify International Agreements About AI Development* (Nov 2024) |
| MIRI26 | *An International Agreement to Prevent the Premature Creation of ASI* (arXiv:2511.10783v3, 2026) |
| FLI | FLI / CIGI, *Draft Articles on the Safe Development and Diffusion of AI* (Web v2, 18 Jun 2026) |
| PAI / AIF | *Pacing AI* / Verified Compute Allocation Disclosures (pacing-ai.com, Supplements A–D) and the AI Futures linkpost |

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
| `[REQUIRES_SOURCE_INSPECTION]` | a source detail that could not be resolved from the retrieved text (`docs/fetched/README.md`) |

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
| A — Annex C cycle leases (Module 2 upgrade) | FLI Annex C clock-cycle-bound authorizations in silicon (`cycle_auth_gate`: exact-cycle stall, anti-replay, chip binding, reversible suspension, irreversible tamper fuse; per-class quotas, masks and deployment-lag checkpoints) and signed hardware telemetry receipts (`vcad_hw_telemetry`); three enforcement modes reconciled with the legacy brick; Rust firmware mirror; Python → Rust → RTL end-to-end chain; shared schema + golden vectors | `rtl/flexheg`, `rtl/integration`, `firmware/flexheg`, `src/hwgov/annexc`, `specs/` |
| B — Verification perimeter (Module 3 upgrade) | MIRI26 CCC / TPP classifier and admission control; VII.3 power-off + VII.4 precision/rate caps (`op_limits_gate` RTL + twin) and inter-chip latency floor (`link_latency_floor` RTL + twin); FLI Annex B.2 digital perimeter (authenticated gateways, three-way metering, Merkle commitments); auditor-managed log; canary channel; ZDR pre-serve gate; deployment-lag gate | `rtl/interconnect/{op_limits_gate,link_latency_floor}.sv`, `src/hwgov/{treaty/ccc,treaty/op_limits,perimeter}` |
| C — Treaty compliance (Module 4 upgrade) | MIRI26 Art. V registry (120/90/14 days, staged consolidation, destruction certificates, 700 W screening); exact-integer FLOP tiers; AI Technique Whitelist verifier; FLI eligibility (six-month certificate, suspensions, ≥ 5 % tax) and the authorization server | `src/hwgov/treaty`, `src/hwgov/annexc/authz_server.py` |
| D — VCAD | PAI accounting ledger (exact H100e aggregation), Supplement C classifier, biweekly signed disclosures with beacon-seeded compute-weighted sampling and five verification tiers (tier 5: silicon receipts + a zero-knowledge committed ledger), two-tier auditing reproducing the Supplement A/B tables, pacing / overhang / Cobb-Douglas simulator | `src/hwgov/vcad` |

Design and wire formats: `ARCHITECTURE.md`. Progress: `TASKS.md`. Dossier: `EXECUTIVE_BRIEF.md`,
`THREAT_MODEL_AND_ASSUMPTIONS.md`, `VERIFICATION_REPORT.md` (exact commands, counts, status matrix),
`FOUNDRY_AND_LAB_HANDOFF.md`, and the red-team logs `reports/redteam_findings.md` (Modules 1–4) and
`reports/redteam_extensions_findings.md` (Extensions A–D: 18 findings, all fixed).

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

The toolchain used and its substitutions (slang via pyslang as the Gate 1 lint, with Verilator and Icarus
as extra linters when installed; YoWASP Yosys/SBY; CXXRTL + MSVC for simulation; libz3 via
`tools/z3shim`) are listed in `VERIFICATION_REPORT.md` §1 and `ARCHITECTURE.md` §1. With the project
virtual environment active:

```
bash scripts/verify_all.sh                      # everything, from scratch, fail-fast, logged (Linux/macOS/WSL)
python tools/verify.py --gate 1                 # lint, synthesis, type checks, cargo, MSVC C, CAD checks
python tools/verify.py --gate 2                 # pytest (incl. RTL co-sim), cargo test, C self-test, SBY, checklist
python tools/verify.py --gate 2 --skip-formal   # without the (long) SymbiYosys runs
python -m pytest tests/m3_boundary -q           # one module's tests
```

Results are written to `reports/gate1.{json,md}`, `reports/gate2.{json,md}` and `reports/logs/`.

## License

Apache-2.0 (`LICENSE`).
