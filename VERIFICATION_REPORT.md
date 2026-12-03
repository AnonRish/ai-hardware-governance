# VERIFICATION_REPORT

> Every number in this file was **observed** from a tool run in this repository's session. Nothing
> is extrapolated. Results recorded during development are labelled *interim*; they are superseded
> by the Gate 1/2/3 runs (§3–§5 for Modules 1–4, §8 for Extensions A–D, §9 for Extensions E–I). The runs
> of §9.9 and §9.10 re-executed everything from scratch on the final sources.

## 1. Host and toolchain (as observed)

| Tool | Version / provenance | Used for |
|---|---|---|
| Python | 3.12.10 (system) + project `.venv` (`--system-site-packages`) | reference software, tests, harnesses |
| pytest / mypy / ruff | 8.1.1 / 2.4.1 / 0.17.5 (pre-installed) | tests, `mypy --strict`, lint+format |
| pyslang (slang) | 12.1.0 (PyPI, installed 2026-11-15 with user approval) | strict SystemVerilog lint (`-Weverything`) |
| Yosys + SBY | YoWASP 0.70.0.0.post1259 (WebAssembly, PyPI) | synthesis, CXXRTL, formal front end |
| SMT solver | z3-solver 5.3.2.0 (libz3) via `tools/z3shim` adapter | `smtbmc` engine for SBY |
| C++ compiler | MSVC 14.44 (VS 2022 Build Tools) | compiles CXXRTL models to DLLs |
| Rust | stable 1.100.0 (MSVC host), clippy 0.1.100, rustfmt 1.11.0 | firmware |
| KiCad | 10.0 (`kicad-cli`) | ERC / netlist export |
| OpenSCAD | 2021.01 | CAD render checks |
| Verilator / Icarus Verilog | 5.032 / 12.0 (Ubuntu packages in WSL, installed 2026-11-25 with user approval; absent before) | lint only, from `verify_all.sh` (§8.2): `--lint-only -Wall` / `-g2012 -Wall` |
| **Not available** | native Yosys/SBY/ABC, Vivado/FPGA board, Linux `tc`/eBPF toolchain (WSL Ubuntu unresponsive at inspection) | see substitutions in `ARCHITECTURE.md` §1 |

## 2. Interim results observed during development (pre-gate)

| Date | Check | Observed result |
|---|---|---|
| 2026-11-15 | slang `-Weverything`: `sha256_stream`, `hmac_sha256` | 0 errors, 0 warnings (after fixing 8 → 4 → 1 → 0 warnings) |
| 2026-11-15 | Yosys `synth` + `check -assert` + no-latch, `synth_xilinx -family xc7`: SHA/HMAC | ok, 0 warnings; HMAC ≈ 2.5k FF / 2.6k LUT on xc7 |
| 2026-11-15 | slang `-Weverything`: `awic_top` (prod + `AWIC_DFT_BUILD`) | 0 errors, 0 warnings (after fixing 12 warnings) |
| 2026-11-15 | Yosys: `awic_top` generic + xc7 | ok, 0 warnings; xc7: 1×RAMB18E1 (weight store), 5×DSP48E1, ~6.3k FF, ~8.4k LUT |
| 2026-11-15 | CXXRTL co-sim: SHA-256/HMAC vs `hashlib`/`hmac` | 10/10 pass (NIST, all padding lengths 1–199 B, RFC 4231 cases 1–4) |
| 2026-11-15 | CXXRTL co-sim: AWIC vs golden model + negatives | 22/22 pass (first run found and fixed an out-of-range weight-store read, caught by a CXXRTL runtime assertion) |
| 2026-11-15 | HWIC generator + co-sim + structure | 15/15 pass; generated modules slang 0/0, no flops/memories |
| 2026-11-15 | Auditor: AWIC/HWIC pass; 5 fixtures flagged | 11/11 tests pass |
| 2026-11-15 | SBY: `awic_weight_auth` prove/cover, `awic_batch_gate` prove/cover, `awic_core` prove/cover, `awic_top` prove | all PASS (k-induction); batch-gate needed 2 strengthening invariants first |
| 2026-11-15 | SBY: `flexheg_zeroize_fsm` prove/cover, `monotonic_counter` prove/cover | all PASS (counter needed a corrected environment assumption) |
| 2026-11-18 | All RTL co-simulation suites after the clock-settle harness fix | 60 passed (31 non-RTL deselected), 673.66 s incl. model rebuilds |
| 2026-11-18 | Cargo lockfile: publish dates of all 26 locked crates | all ≤ 2026-11-04 (≥ 2 weeks old) |
| 2026-11-18 | `cargo test` (firmware) | 17 passed (first run: 1 PUF failure → enrollment now majority-votes 9 reads, repetition 11) |
| 2026-11-18 | `cargo clippy --all-targets -- -D warnings` (pedantic enabled) / `cargo fmt --check` / no_std build | exit 0 / exit 0 / exit 0 (after fixing 10 pedantic findings) |
| 2026-11-18 | Python ↔ Rust firmware harness incl. end-to-end AWIC RTL | 24 passed |
| 2026-11-18 | `ruff check`, `ruff format --check`, `mypy --strict` (36 files) | all clean |
| 2026-11-18 | OpenSCAD 2021.01 `--hardwarnings` renders (3 drafts) + independent STL validator | rc 0, 0 warnings; closed/oriented solids; body counts 2/5/2 (one floating part found and fixed) |
| 2026-11-18 | `kicad-cli sch erc --severity-all` (3 schematics) + netlist export vs. intended connectivity | 0 violations each; netlists match exactly (10, 12, 11 nets) |
| 2026-11-18 | CAD test suite | 12 passed (incl. negative STL/generator cases) |
| 2026-11-18 | Module 3 router / sealing / tap / beacon / recomputation / bottleneck tests | 13 passed |
| 2026-11-18 | slang `-Weverything`: `pod_rate_limiter` | 0 errors, 0 warnings (first run) |
| 2026-11-18 | Yosys generic + `synth_xilinx -family xc7`: `pod_rate_limiter` | ok, 0 warnings each; xc7: 341 FDCE, 96 CARRY4, ~604 LUT |
| 2026-11-18 | SBY `pod_rate_limiter` prove (production parameters) / cover (reduced parameters) | PASS by k-induction (383 s) / PASS, 8 of 8 cover statements reached |
| 2026-11-18 | CXXRTL co-sim `pod_rate_limiter` vs bit-exact Python twin | 9 passed (first run: a reset-cycle mismatch traced to the harness reading outputs one evaluation early; fixed by settling twice) |
| 2026-11-18 | MSVC 14.44 `cl /std:c11 /W4 /WX`: `netgw/test_tb_core.c`, `netgw/tb_dll.c` | 0 warnings (first attempt failed on 4 × C4127 for constant layout checks; moved to `_Static_assert`) |
| 2026-11-18 | Native `test_tb_core.exe` | `TB_CORE_TESTS passed=29 failed=0` |
| 2026-11-18 | Gateway tests (ctypes C-vs-Python policer cross-check, tc / bpftool generators) | 12 passed |
| 2026-11-18 | `netgw/pod_limiter.bpf.c` | NOT compiled or loaded: no clang, kernel or `tc` on this host — [UNEXECUTED_OFFLINE] |
| 2026-11-18 | Bandwidth calculator vs MIRI pp. 123–129 | 6 passed (exact: 85 KB/s, 17 KB/s, 278,528 B, 12.5 and 1,250 tok/s; within 1 %: 812 GB, 131 GB/s, 13.1 MB/s) |
| 2026-11-18 | Transparency exporter + public ledger | 5 passed |
| 2026-11-18 | Telemetry pipeline on SYNTHETIC telemetry | 15 passed (first run: 1 failure from an unrealistic test scenario — 200 kW base load; corrected and a sensitivity-limit assertion added) |
| 2026-11-18 | Module 3 full suite | 60 passed (64.8 s) |
| 2026-11-18 | `ruff check`, `ruff format --check`, `mypy --strict` (67 files) | all clean |
| 2026-11-18 | Module 4 location tests (incl. Rust firmware LOC1 end-to-end) | 5 passed |
| 2026-11-18 | Module 4 fab tests | 4 passed (Pois(3) = 0.9502; exact 0.9504; MC 0.950) |
| 2026-11-18 | Module 4 ledger tests | 7 passed (first run: 2 failures, both test-side — a rounding helper and a mis-stated expectation about the transitional breakout ledger; corrected) |
| 2026-11-18 | Module 4 training-proof / TEE / escrow / PoW tests | 13 passed (first run: a 13-byte SNP1 nonce in `training_proofs.train` raised WireError — fixed with a fixed-length derived nonce) |
| 2026-11-18 | Module 4 full suite | 29 passed |
| 2026-11-18 | Lint incident | `ruff check --select RUF100,F401 --fix` stripped 22 legitimate `noqa` directives repo-wide; detected by the next full `ruff check` (22 newly exposed findings), restored with justifications (one replaced by moving an import); re-tested: 66 passed across the touched suites |
| 2026-11-18 | `ruff check`, `ruff format --check`, `mypy --strict` (80 files) | all clean |

## 3. Gate 1 — build / lint / synthesis cleanliness

Runner: `python tools/verify.py --gate 1` (`src/hwgov/gates.py`); machine-readable results in
`reports/gate1.json`, full tool output in `reports/logs/gate1_*.log`.

**Run history (all observed):**

1. First full run (2026-11-18): 12/13 PASS — `slang` FAILED on all 22 tops with the pattern "1 error, −1
   warnings" per top. Cause: a gate-runner bug — the lint driver's child interpreter could not import
   `hwgov` (`src/` not on its path when launched from `tools/verify.py`). Fixed in
   `src/hwgov/eda/lint.py` (`_child_env()`); not an RTL problem.
2. Re-run of `slang` after that fix: 22 tops, 0 errors, **2 warnings**, both in deliberately vulnerable
   auditor fixtures — `fx_split_head_partial_sums.sv:26` (`-Warith-op-mismatch`, 32-bit vs 16-bit
   operands) and `fx_writable_k_operand.sv:16` (`-Wunused-but-set-variable`, `s_q`). Fixed without
   weakening the fixtures (32-bit sign extension; token now emitted from the registered score); the
   auditor still FAILs both (R1+R2 / R2; `tests/m1_awic/test_audit.py` 11 passed) and the two fixture
   reports were regenerated with the same 4-bit egress budget (all 8 audit reports schema-valid).
3. Full run, pre-Gate-3 code (`reports/gate1.json` generated 2026-11-18T23:33:31Z): **13/13 PASS**.

| Check | Command | Status | Observed | Seconds |
|---|---|---|---|---|
| slang | pyslang -Weverything (`hwgov.eda.lint`) on every RTL top | PASS | 22 tops, 0 errors, 0 warnings | 11.3 |
| yosys_generic | yowasp-yosys `synth` + `check -assert` + no-latch | PASS | 17 tops, 0 failing, 0 warnings | 530.2 |
| yosys_xilinx | yowasp-yosys `synth_xilinx -family xc7` | PASS | 3 tops, 0 failing, 0 warnings | 140.5 |
| ruff_check | `python -m ruff check src tests tools` | PASS | All checks passed | 2.9 |
| ruff_format | `python -m ruff format --check src tests tools` | PASS | 77 files already formatted | 0.4 |
| mypy | `python -m mypy src tests tools/verify.py` (strict) | PASS | 82 files clean | 2.0 |
| cargo_build | `cargo build --release` | PASS | 0 warnings | 3.9 |
| cargo_build_no_std | `cargo build --release --no-default-features --lib` | PASS | 0 warnings | 0.2 |
| cargo_clippy | `cargo clippy --all-targets -- -D warnings` (pedantic enabled in `Cargo.toml`) | PASS | 0 warnings | 1.6 |
| cargo_fmt | `cargo fmt --check` | PASS | clean | 1.0 |
| msvc_c | `cl /std:c11 /W4 /WX` `netgw/test_tb_core.c`, `netgw/tb_dll.c` | PASS | 2 translation units, 0 warnings | 10.3 |
| openscad | `openscad --hardwarnings` + independent STL validator | PASS | 3/3 models valid solids, expected body counts | 41.7 |
| kicad_erc | `kicad-cli sch erc --severity-all` + netlist export/compare | PASS | 3/3 schematics, 0 violations, netlists match | 6.9 |

Environment recorded by the runner: Python 3.12.10, Windows 11 (10.0.26300), cargo/rustc 1.100.0.
Not covered by Gate 1: Verilator lint (absent at the time; since 2026-11-25 Verilator and Icarus lint run as
a separate `verify_all.sh` step, §8.2), clang/BPF compilation of `netgw/pod_limiter.bpf.c`
(`[UNEXECUTED_OFFLINE]`), Linux `tc`.

## 4. Gate 2 — simulation, formal, adversarial negatives

Runner: `python tools/verify.py --gate 2`; results in `reports/gate2.json`, JUnit XML in
`reports/pytest-junit.xml`, logs in `reports/logs/gate2_*.log`.

**Run on the pre-Gate-3 code** (`reports/gate2.json` generated 2026-11-18T23:40:31Z): **17/17 PASS**.

| Check | Status | Observed | Seconds |
|---|---|---|---|
| pytest (all suites, incl. CXXRTL RTL co-simulation and the Rust firmware harness) | PASS | 218 passed, 0 failed, 0 errors, 0 skipped | 110.3 |
| `cargo test --release` | PASS | 17 passed, 0 failed | 5.7 |
| native `test_tb_core.exe` | PASS | 29 passed, 0 failed | 5.0 |
| SBY `awic_weight_auth` prove / cover | PASS / PASS | k-induction / all covers reached | 6.9 / 5.2 |
| SBY `awic_batch_gate` prove / cover | PASS / PASS | | 5.4 / 11.0 |
| SBY `awic_core` prove / cover | PASS / PASS | | 14.1 / 75.2 |
| SBY `awic_top` prove | PASS | (re-run after the `awic_load_pkg` split, as required in TASKS) | 8.4 |
| SBY `flexheg_zeroize_fsm` prove / cover | PASS / PASS | | 5.4 / 4.8 |
| SBY `monotonic_counter` prove / cover | PASS / PASS | | 7.2 / 4.3 |
| SBY `pod_rate_limiter` prove / cover | PASS / PASS | production parameters / reduced parameters | 125.0 / 5.4 |
| adversarial checklist 1–9 | PASS | 9/9 items: every mapped test case passed and every mapped proof is PASS | — |

The SBY wall times differ from the first development runs (e.g. `pod_rate_limiter` prove 125 s here vs
383 s earlier on 2026-11-18); both values are as reported by SBY, and host load was not controlled.

**Adversarial checklist (user items 1–9) → evidence, as mapped by `hwgov.gates.ADVERSARIAL`:**

| # | Claim | Test functions (cases) | Proofs |
|---|---|---|---|
| 1 | Arbitrary Q/K/V injection, gradient offload or activation readout is rejected or unreachable | 7 (11) — illegal opcodes, zero token port, no test port, auditor on AWIC and 5 fixtures, residual capacity, HWIC has no load path | `awic_core` prove, `awic_top` prove |
| 2 | One flipped weight bit fails hash authentication and locks the core | 3 (7) — single-bit tamper ×n, wrong-length images, DFT test mode | `awic_weight_auth` prove + cover |
| 3 | Missed quorum heartbeats / tamper trips force zeroization and fail-closed bricking | 7 (17) — RTL FSM and Rust firmware | `flexheg_zeroize_fsm` prove + cover |
| 4 | Altered outputs / bypassed workloads detected by recomputation and power/FLOP reconciliation | 5 (6) | — (software) |
| 5 | Firmware rollback and expired/replayed licences rejected | 5 (5) — secure boot, firmware update, licence rejections, RTL counter | `monotonic_counter` prove + cover |
| 6 | Bypassing the classifier signature gate leaves the AWIC stalled | 7 (7) — bad/wrong-key/unbound/replayed tickets in RTL, HWIC, classifier, firmware | `awic_batch_gate` prove + cover |
| 7 | Reverse traffic fails in unidirectional mode; DiLoCo / CocktailSGD sync throttled and alarmed | 4 (6) — RTL co-sim incl. randomized lockstep | `pod_rate_limiter` prove + cover |
| 8 | Spoofed telemetry (incl. 50 % duty-cycle training, omitted recomputation FLOPs) raises alerts | 4 (11) — on synthetic telemetry only | — (software) |
| 9 | Split-run training with non-certified seeds fails the transcript check | 3 (3) | — (software) |

## 5. Gate 3 — red-team audit, fixes, and re-run of Gates 1–2

**Red-team pass** (`reports/redteam_findings.md`): re-read of the firmware state machine and every
verification path, the AWIC chip boundary and weight-lock FSM, router / sealing / recomputation / beacon,
training-transcript verifier, fab reconciliation, location attestation, CPU-TEE classifier model and gate
runner; a pattern sweep of `src/` (no unsafe deserialisation, no shell use, the only MAC comparison uses
`hmac.compare_digest`); and an ARCHITECTURE-vs-code comparison. **17 findings**: 1 high (protocol model:
the transcript verifier trusted a key supplied by the prover), 4 medium (WIN1 tickets not bound to the pod;
response-ciphertext padding / extra-recipient exfiltration through the router; mis-routing with more than one
cluster; fab log not hash-chained, so truncation of the newest records was undetectable), 6 low, 6
informational. One finding (RT-13, classifier-policy encoding collision) was demonstrated concretely before
fixing (two different policies encoded to the same bytes `b'v|8|1'`).

**Fixes:** 13 findings fixed (2 of them documentation), 1 partly fixed / partly documented (RT-09), 3
documented as residual risk (RT-08, RT-10, RT-11; `THREAT_MODEL_AND_ASSUMPTIONS.md` §5). Each code fix has a
regression test; before the gate re-run the affected suites were run and observed passing (62 Python tests
across the classifier, router and Module 4 suites; 29 firmware-harness and location tests; `cargo test` 17).
Pre-fix gate artifacts are archived in `reports/pre_gate3/`.

**Gate 1 re-run on the fixed code** (`reports/gate1.json`, 2026-11-18T23:53:05Z): **13/13 PASS**

| Check | Observed | Seconds |
|---|---|---|
| slang (22 tops) | 0 errors, 0 warnings | 12.5 |
| Yosys generic (17 tops) / `synth_xilinx` (3 tops) | 0 failing, 0 warnings / 0 failing, 0 warnings | 369.7 / 92.5 |
| ruff check / ruff format --check / mypy --strict | clean / 77 files formatted / 82 files clean | 0.2 / 0.2 / 1.0 |
| cargo build / no_std build / clippy `-D warnings` / fmt --check | 0 warnings each | 0.2 / 1.3 / 0.5 / 0.3 |
| MSVC `/std:c11 /W4 /WX` (2 translation units) | 0 warnings | 7.6 |
| OpenSCAD `--hardwarnings` + STL validator (3 models) | valid solids, expected body counts | 41.6 |
| kicad-cli ERC + netlist compare (3 schematics) | 0 violations, netlists match | 4.0 |

**Gate 2 re-run on the fixed code** (`reports/gate2.json`, 2026-11-19T00:00:25Z): **17/17 PASS**

| Check | Observed | Seconds |
|---|---|---|
| pytest (all suites) | **228 passed**, 0 failed, 0 errors, 0 skipped (218 + 10 Gate 3 regression cases) | 126.7 |
| `cargo test --release` | 17 passed, 0 failed | 0.5 |
| native `test_tb_core.exe` | 29 passed, 0 failed | 4.5 |
| SBY prove: `awic_weight_auth`, `awic_batch_gate`, `awic_core`, `awic_top`, `flexheg_zeroize_fsm`, `monotonic_counter`, `pod_rate_limiter` | 7/7 PASS (k-induction) | 5.9, 7.5, 8.3, 11.3, 5.2, 6.0, 148.8 |
| SBY cover: same jobs except `awic_top` | 6/6 PASS (all cover statements reached) | 5.2, 13.6, 77.1, 5.7, 6.3, 6.6 |
| adversarial checklist 1–9 | 9/9 covered by passing tests and, where mapped, PASS proofs | — |

## 6. Status matrix

Tags: `[VERIFIED_IN_TOOL]` = executed here and the tool reported success · `[SYNTAX_CHECKED_ONLY]` = parsed or
linted, not executed · `[UNEXECUTED_OFFLINE]` = not run (tool or platform unavailable here) ·
`[DRAFT_REQUIRES_EE_ME_REVIEW]` = mechanical/electrical draft · `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` = only a
fab, a hardware lab or a red team can establish it. "Verified in tool" always means *the model or code*,
never silicon, a board or a physical enclosure.

| Artifact | Tag | Evidence (sections above) |
|---|---|---|
| `rtl/common` SHA-256 core/stream, HMAC | `[VERIFIED_IN_TOOL]` | slang 0/0, Yosys generic + xc7 0 warnings, co-sim vs `hashlib`/`hmac` (FIPS 180, all padding lengths 1–199 B, RFC 4231) |
| `rtl/awic` AWIC (weight lock, batch gate, core, attention, top) | `[VERIFIED_IN_TOOL]` | lint, synthesis, 22 co-sim tests vs golden model, SBY prove + cover (`awic_weight_auth`, `awic_batch_gate`, `awic_core`, `awic_top` prove) |
| `rtl/hwic` generated HWIC + `hwgov.msic` generator | `[VERIFIED_IN_TOOL]` | lint, synthesis, 15 tests (co-sim vs golden model, determinism, no write port); no separate SBY job for `hwic_top` (it reuses the proven `awic_batch_gate`) |
| `rtl/flexheg` zeroization FSM, anti-rollback counter | `[VERIFIED_IN_TOOL]` | lint, synthesis, 16 co-sim tests, SBY prove + cover |
| `rtl/interconnect/pod_rate_limiter.sv` | `[VERIFIED_IN_TOOL]` | lint, generic + xc7 synthesis, SBY prove at production parameters + cover, 9 co-sim tests vs bit-exact twin |
| `rtl/audit_fixtures` (deliberately vulnerable) | `[VERIFIED_IN_TOOL]` | lint-clean; the auditor FAILs every fixture on the intended rules; reports in `reports/audit_*.json` |
| `src/hwgov/audit` GEMM-laundering auditor | `[VERIFIED_IN_TOOL]` | 11 tests; schema-valid JSON reports (RTL-level netlists only) |
| `firmware/flexheg` Rust firmware (host simulation) | `[VERIFIED_IN_TOOL]` | cargo build (std + no_std) / clippy `-D warnings` / fmt / 17 unit tests; 24 Python-harness tests incl. end-to-end with the AWIC RTL |
| Firmware on a real secure processor; PUF; tamper sensors; battery zeroization | `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` | PUF and sensors are simulated (`FOUNDRY_AND_LAB_HANDOFF.md` §2) |
| `src/hwgov/router`, `recompute`, `beacon`, `transparency` | `[VERIFIED_IN_TOOL]` | Module 3 tests incl. Gate 3 regressions; enclave and TEE sealing are modelled, not implemented |
| `src/hwgov/interconnect` (twin, traffic, bandwidth, policer, tc generator) | `[VERIFIED_IN_TOOL]` | co-sim, MIRI figure reproduction, C-vs-Python cross-check; generated `tc`/`bpftool` commands themselves are `[UNEXECUTED_OFFLINE]` |
| `netgw/tb_core.h`, `pod_limiter_maps.h`, `tb_dll.c`, `test_tb_core.c` | `[VERIFIED_IN_TOOL]` | MSVC `/std:c11 /W4 /WX` 0 warnings, 29/29 native checks, `_Static_assert` layouts, ctypes cross-check |
| `netgw/pod_limiter.bpf.c` | `[UNEXECUTED_OFFLINE]` | not compiled or loaded: no clang, kernel or `tc` on this host |
| `src/hwgov/telemetry` | `[VERIFIED_IN_TOOL]` (pipeline) | tests on **synthetic** telemetry only; real detection rates `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` |
| `src/hwgov/location`, `fab`, `ledger`, `training_proofs`, `tee_chain`, `escrow`, `pow` | `[VERIFIED_IN_TOOL]` | Module 4 tests incl. Gate 3 regressions; HP/MIRI figures reproduced as stated in §2 (one HP figure not reproduced exactly) |
| Multi-GPU TEE attestation on real accelerators | `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` | `tee_chain` uses a simulated vendor root (MIRI p. 40 / p. 70 caveats) |
| `cad/openscad` enclosure, Faraday rack, bandwidth switch | `[DRAFT_REQUIRES_EE_ME_REVIEW]` | renders with `--hardwarnings`, valid solids, expected body counts — geometry only |
| `cad/kicad` compliance bus, power guard, tamper-mesh monitor | `[DRAFT_REQUIRES_EE_ME_REVIEW]` | ERC 0 violations, netlists match the intended connectivity — schematics only, no layout |
| AWIC/HWIC silicon, layout, DFT, fault injection, side-channel evaluation | `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` | `FOUNDRY_AND_LAB_HANDOFF.md` §1 |

No artifact is in the `[SYNTAX_CHECKED_ONLY]` category: everything that was parsed was also executed or
proven, except the items tagged `[UNEXECUTED_OFFLINE]`, which were not even compiled.

---

## 7. Extensions A–D (2026-11-19) — interim results observed during development

Host additions: WSL bash now runs (`scripts/verify_all.sh` is driven from WSL against the Windows toolchain);
Git Bash on Windows fails to fork (`0xC0000142`), so PowerShell was used for interactive runs. Verilator and
Icarus Verilog were installed neither on Windows nor in WSL at this point (both were added to WSL on
2026-11-25, §8.2). Every row below was observed in this session; the from-scratch gate runs that supersede
them are in §8.

| Check | Observed result |
|---|---|
| Baseline before any change (fresh worktree) | pytest **227 passed / 1 failed** (`test_hwic.py::test_generation_is_deterministic_and_committed`: CRLF conversion of committed LF RTL by `core.autocrlf`); fixed with `.gitattributes` + lossless re-normalisation → **228 / 228**; `cargo test` 17 / 17 |
| KiCad check hygiene | the CAD test rewrote the committed `.net` snapshots (path / timestamp churn) on every run; now refreshed only when connectivity changes |
| slang `-Weverything`: every new top | 0 errors, 0 warnings (after fixing unused package parameters, `unique case` + `default`, signedness casts, packed↔vector conversions and unconnected outputs) |
| SBY `cycle_lease_core` prove / cover | PASS by k-induction (36 s) / PASS, all 10 cover statements reached (7 s) |
| SBY `vcad_hw_telemetry` prove (meters + receipt FSM together) | **TIMEOUT** after 932 s → meters split into `vcad_meter.sv`; receipt FSM verified by co-simulation |
| SBY `vcad_meter` prove with a direct 9-term 64-bit partition sum | **TIMEOUT** after 901 s; at an 8-bit width **TIMEOUT** after 1,200 s |
| SBY `vcad_meter` prove without the sum | induction **FAIL**: counterexample from an unreachable state with `idle_q = 2^64 − 1` wrapping (missing per-meter bounds) → added `idle ≤ total`, `active[c] ≤ total`: PASS (49 s) |
| SBY `vcad_meter` prove, final (per-meter bounds + per-cycle lemma + partition theorem via running partial sums, 64-bit) / cover | **PASS** by k-induction (310 s) / PASS (6 s) |
| SBY `op_limits_gate` prove / prove_rate (TW 32, FRAC 4) / cover | PASS (5 s) / PASS (868 s) / PASS (5 s); an earlier production-width rate proof did not finish in > 10 min |
| SBY `link_latency_floor` prove / cover | first induction **FAIL** (CTI with the delivered flag set before the delay elapsed; missing strengthening) → invariant `delivered ⇒ age > delay`: **PASS** (7 s) / PASS, 3 covers (6 s) |
| CXXRTL: `cycle_auth_gate`, `cycle_lease_core` (4 seeds × 3,000 cycles lockstep), `vcad_hw_telemetry` | 18 passed |
| Rust firmware: clippy `-D warnings`, fmt, `cargo test` (incl. 6 golden-vector tests) | clean, clean, 30 passed |
| Python ↔ firmware lease harness (all three modes) / schema + protocol tests | 16 passed / 12 passed (first run: a replay-window test assumed floor semantics the RTL does not have → documentation of `load_floor` corrected in Python and Rust; test checks the real contract) |
| End-to-end Python → Rust → RTL → receipt → Python | first runs did not terminate: (1) the AWIC test re-ran the golden model on every simulated cycle; (2) the batch ticket was dropped before `tk_ready`; (3) the AWIC behind the clock gate never advanced — CXXRTL computes the derived `gclk` after sampling edges and commits its previous value, so edges were lost (`(* keep *)` did not help). Fixed with `CxxrtlSimulator(derived_clock_levels=1)`; afterwards **3 passed** (45 s): exactly 300 AWIC edges under a 300-cycle lease, frozen, then the golden tokens `[13, 10, 9, 3, 1, 6]` after renewal |
| Extension B + C suites | 77 passed (incl. `op_limits_gate` lockstep, 3 seeds × 3,000 cycles); then 12 op-limits tests incl. the latency-floor lockstep (5 configurations) |
| Extension D suites | 82 passed (tier-5 validation with receipts + ZK ledger ≈ 8 s); pacing 8 passed after adding conditional caps |
| ZK smoke test | edwards25519 scalar multiplication reproduces the `cryptography` Ed25519 public key for a fixed seed; G and H have order L; 64-bit range proof: prove 0.33 s, verify 0.64 s; a tampered bucket opening is rejected |
| Full suite before the final additions | **436 passed**, 0 failed (493 s) |
| ruff check / ruff format --check / mypy --strict | all clean (129 files / 134 files) |
| Gate 1 preview run (before `link_latency_floor` was added) | **13/13 PASS**: slang 29 tops 0/0; Yosys generic 24 tops and `synth_xilinx` 6 tops, 0 failing / 0 warnings; ruff, ruff format (129 files), mypy (134 files); cargo build, no_std build, clippy `-D warnings`, fmt; MSVC 0 warnings; OpenSCAD 3/3; KiCad 3/3 |
| `link_latency_floor` synthesis (generic / xc7) | ok, 0 warnings: 1,150 / 858 cells |

---

## 8. Extensions A–D — Gate 3 red team, Lint+, fixes, and the final from-scratch run

### 8.1 Gate 3: fresh-context red-team audit

A subagent with no prior context audited every Extension A–D artifact read-only: no builds, simulations or
proofs of its own, only pure-Python demonstrations. It reported **18 findings**: 2 critical, 5 high,
4 medium, 6 low and 1 informational. All 18 are fixed. `reports/redteam_extensions_findings.md` has the
findings, the fix for each, and the regression tests that cover it.

The following was observed in this session, before and after the fixes. Only finding 1 (with the receiver
bug found while fixing it) was reproduced against the unfixed code. For the other findings the auditor's
evidence stands, and the new tests ran against the fixed code only.

| Finding | Before the fix (observed) | After the fix (observed) |
|---|---|---|
| 1 — ACG1 receiver accepts a zero-tag forgery on a stale MAC completion | CXXRTL `cycle_auth_gate`: the HMAC computation abandoned by an over-long message, a suspension in the tag phase or a suspension while waiting for the MAC completes 311 / 313 / 312 cycles later; a zero-tag ACG1 whose start cycle coincides with it is **accepted** (reason 0) and authorizes **1,000** compute cycles, lifting the suspension. The four new receiver tests fail on the unfixed RTL. BMC (depth 24, property only) of the unfixed receiver: assertion failure at **step 10** | same alignments rejected with reason TAG, 0 cycles, suspension kept; the four tests pass; `formal/acg1_receiver.sby` prove (k-induction) + cover PASS |
| 1 (found while fixing) — an abort on the last tag byte swallowed the next message | the new test times out on the unfixed RTL (receiver left draining) | passes |
| 2 — replay / suspension / ruleset state lost on power cycles | not re-run against the old firmware (its simulator had no power-cycle command); follows from the old code, where all of that state lived in RAM | firmware power-cycle, store-fault and validity tests, the gate floor-restore test and the end-to-end power-cycle test pass; `cycle_lease_core` prove (incl. cross-reset non-replay) PASS |
| `op_limits_gate` rate proof slowed down by the finding-9 latch | `prove_rate` PASS in 3,307 s (was 868 s), close to the 3,600 s limit | latch assertions proved in `prove`, left out of the rate-observer build: `prove_rate` 493 s (480 s and 1,186 s in the from-scratch runs of 2026-11-20 and 2026-11-25, §8.3) |
| Receiver full-length acceptance cover | depth-172 BMC cover **TIMEOUT** after 3,602 s | task removed; full-length acceptance after a stale completion is witnessed by co-simulation with the real HMAC instead |

### 8.2 Lint+: Verilator and Icarus (2026-11-25)

With the user's approval, Verilator 5.032 and Icarus Verilog 12.0 were installed in WSL Ubuntu
(`apt-get install verilator iverilog`). Until then the Lint+ step of `scripts/verify_all.sh` was recorded
as `[UNEXECUTED_OFFLINE]`. Running it exposed three defects in the step itself:

- `-Werror` is not a Verilator 5 option (Verilator suggests `-Werror-<code>`), so the step could never have
  passed. It is not needed: Verilator exits non-zero on any warning unless `-Wno-fatal` is given.
- `--top-module=NAME` is rejected; the top is now passed as two arguments.
- Tops were looked up by name, so the `AWIC_DFT_BUILD` configuration of `awic_top` was never linted, and
  the generated HWIC tops and the audit fixtures were outside the step. It now lints the same 30 tops as
  slang, by index.

The step now fails on any output from either tool. With `--quiet` a clean Verilator run prints nothing, and
Icarus reports some diagnostics with exit code 0. Each run is kept as
`reports/logs/lintplus_<tool>_<top>.log`.

First run on the unmodified sources (observed). slang `-Weverything` had reported none of these:

| Tool | Finding | Where (tops affected) | Fix |
|---|---|---|---|
| Verilator | `UNUSEDSIGNAL` `block_q[511:504]` | `sha256_stream` (8 tops) | the last byte of a block goes straight to the core, so the register holds 63 bytes (504 bits) |
| Verilator | `UNUSEDSIGNAL` `tok_pos[4:3]` | `awic_batch_gate` (3) | position sized `$clog2(CTX)`, with an explicit cast |
| Verilator | `UNUSEDSIGNAL` `rem_q[12]`, `quo_q[16]` | `awic_attention` (3) | S lies in [256, 256·CTX], so the restoring division needs 12 remainder bits and 9 quotient bits; the narrowed registers hold exactly the bits the old ones exposed |
| Verilator | `UNUSEDSIGNAL` `rounded[39:32]` | `awic_attention` (3) | explicit 32-bit truncation (a 40-bit value shifted right by 16 has 24 significant bits) |
| Verilator | `SYNCASYNCNET` `rst_n` | `monotonic_counter` (1) | `rst_n` was the asynchronous reset of the accept/reject flops and a synchronous term of the fuse write. The write enable is now a named wire, `burn = rst_n && grant`; the fuse array still has no reset |
| Verilator | `WIDTHTRUNC`: 5-bit index into the 16-stage pipeline | `link_latency_floor` (1) | stage index sized `$clog2(MAX_DELAY)`: the delay lies in [1, MAX_DELAY], so the index lies in [0, MAX_DELAY − 1]. Generic synthesis 1,150 → 1,113 cells |
| Icarus | elaboration error, so `awic_top`, `hwic_top` and `awic_leased_top` did not elaborate | `awic_attention.sv:120`: a bit of a variable-indexed element inside a replication (legal SystemVerilog that Icarus 12 rejects) | the element gets its own wire |
| Icarus | "sorry: constant selects in always_* processes are not currently supported", exit code 0 (one note per instance) | `sha256_core` (8 tops, 52 notes), `sha256_stream` (8 tops, 13 notes), `cycle_lease_core` (4), `awic_batch_gate` (3) | constant selects moved out of `always_comb` into continuous assignments or casts. The note means Icarus widens the sensitivity list; the logic is unchanged |

Extending the step to the generated HWIC tops and the audit fixtures found the same Icarus elaboration error
in three fixtures and unused register bits in two (`fx_writable_k_operand`, `fx_unauthenticated_weights`).
The fixtures now sign-extend through a cast instead of a replicated bit select, and derive their toy token
from the whole register. They still fail the audit rules they exist to demonstrate
(`tests/m1_awic/test_audit.py`).

The committed audit reports (`reports/audit_*.json`) were regenerated with the options of that test. Every
rule status is unchanged. The netlist statistics change with the narrower registers: for `awic_top`,
`dyn_result` goes from 499 to 490 tagged bits. `fx_split_head_partial_sums` regenerates byte-identical, which
shows the cast elaborates to the same netlist as the replication it replaced. The finding wording also
changed for `fx_jtag_tap`, whose RTL is untouched, because the committed files predated the auditor's current
wording.

None of the findings was a functional bug. Apart from the fixtures' toy token, no fix changes any output in
a reachable state. After the fixes (observed): Verilator and Icarus print nothing for all 30 tops, and slang
`-Weverything` reports 0 errors and 0 warnings on all 30. One more fix was needed for slang: a size cast kept
the sign of the `int` loop variable in `cycle_lease_core`, so the loop variable is now unsigned. Yosys
synthesis of the changed tops is clean. Before the final run, the 11 prove and cover tasks of the six affected
proof jobs passed, and so did the 98 co-simulation and audit tests of the changed RTL (run before the
fixtures took their final cast form, which the audit regeneration above checked). §8.3 repeats all of this
from scratch.

### 8.3 Final run: `scripts/verify_all.sh` from scratch after the last edit

```
wsl env HWGOV_PYTHON=/mnt/c/Users/USER/Desktop/ai-hardware-governance/.venv/Scripts/python.exe \
    HWGOV_REQUIRE_VERILATOR=1 bash scripts/verify_all.sh
```

`USER` stands for the reference host's Windows user name (§9.10).

- **Host and duration.** WSL bash drove the Windows toolchain: Python 3.12.10 from the project `.venv`,
  YoWASP Yosys/SBY, libz3, MSVC for CXXRTL, Rust (MSVC host). Verilator and Icarus ran inside WSL.
  `HWGOV_REQUIRE_VERILATOR=1` makes their absence fatal rather than `[UNEXECUTED_OFFLINE]`. The run went
  from 2026-11-25T17:13:40Z to 19:05:39Z, about 1 h 52 min, and exited 0.
- **Clean start.** `build/{cxxrtl,synth,formal,netgw}` were removed and `cargo clean` removed 600 files
  (103.1 MiB), so every CXXRTL model, synthesis run, proof and Rust artifact was rebuilt.
- **Logs.** `reports/verify_all.log`, `reports/gate{1,2}.{md,json}` and the 60 Lint+ logs
  `reports/logs/lintplus_*.log`, all of them empty.
- **Edits after launch.** Only documentation changed after the run started: §8.1–§8.4 of this report,
  `EXECUTIVE_BRIEF.md` and `TASKS.md`. No test or gate reads these files.

**Gate 1 — 13/13 PASS**

| Check | Observed | Seconds |
|---|---|---|
| slang `-Weverything` | 30 tops, 0 errors, 0 warnings | 49.9 |
| Yosys generic synthesis + `check -assert` + no-latch | 25 tops, 0 failing, 0 warnings | 1,005.2 |
| Yosys `synth_xilinx -family xc7` | 7 tops, 0 failing, 0 warnings | 528.4 |
| ruff check / ruff format --check | all checks passed / 129 files formatted | 2.5 / 0.8 |
| mypy --strict | 134 files clean | 8.2 |
| cargo build (std) / build (no_std) / clippy `-D warnings` / fmt --check | 0 warnings each | 118.2 / 8.5 / 79.6 / 4.4 |
| MSVC `/std:c11 /W4 /WX` | 2 translation units, 0 warnings | 18.6 |
| OpenSCAD / KiCad ERC | 3/3 valid solids / 3/3 schematics, 0 violations | 96.8 / 26.2 |

**Lint+ — 60/60 runs clean.** Verilator 5.032 (`--quiet --lint-only -Wall`) and Icarus Verilog 12.0
(`-g2012 -Wall -o /dev/null`) ran on the 30 tops of the slang lint: both `awic_top` builds, the generated HWIC
tops and the audit fixtures. All 60 runs exited 0 and printed nothing. The step took 92 s.

**Gate 2 — 28/28 PASS**

| Check | Observed | Seconds |
|---|---|---|
| pytest (all suites, incl. CXXRTL co-simulation, firmware harness, Python → Rust → RTL end-to-end) | **483 passed**, 0 failed, 0 errors, 0 skipped | 2,046.6 |
| `cargo test --release` (27 unit + 6 golden-vector) | 33 passed, 0 failed | 21.7 |
| native `test_tb_core.exe` | 29 passed, 0 failed | 10.4 |
| SBY, Modules 1–4 (13 tasks) | all PASS: `awic_weight_auth` prove 22 s / cover 36 s, `awic_batch_gate` 30 / 60 s, `awic_core` 50 / 177 s, `awic_top` prove 43 s, `flexheg_zeroize_fsm` 19 / 15 s, `monotonic_counter` 21 / 17 s, `pod_rate_limiter` 262 / 14 s | — |
| SBY, Extensions A–D (11 tasks) | all PASS: `cycle_lease_core` prove 108 s / cover 18 s, `acg1_receiver` prove 17 s / cover 15 s, `vcad_meter` prove 363 s / cover 12 s, `link_latency_floor` 17 / 10 s, `op_limits_gate` prove 16 s / `prove_rate` 1,186 s / cover 21 s | — |
| adversarial checklist 1–24 | 24/24 items covered by passing tests and proofs (176 test references across the 24 items, all resolving to passed results) | 0.0 |

Wall-clock times differ between runs on this host. `op_limits_gate.sv` and its proof file are unchanged since
2026-11-20, yet `prove_rate` took 480 s in that day's run and 1,186 s here. pytest took 5,720.6 s then and
2,046.6 s here.

**Earlier run (2026-11-20).** The same script, without `HWGOV_REQUIRE_VERILATOR`, also passed from scratch
after the Gate 3 fixes, from 12:57:13Z to 15:17:44Z (about 2 h 20 min, exit 0). Its check counts were the
same: Gate 1 13/13, Gate 2 28/28, 483 tests. Lint+ was recorded as `[UNEXECUTED_OFFLINE]` because neither
tool was installed. The §8.2 fixes came after that run.

### 8.4 Status matrix — Extensions A–D

The tags are those of §6.

| Artifact | Tag | Evidence |
|---|---|---|
| `rtl/flexheg` `cycle_lease_core`, `auth_replay_window`, `cycle_auth_pkg`, `acg1_pkg` | `[VERIFIED_IN_TOOL]` | slang 0/0, synthesis 0 warnings; SBY prove + cover: (a) exact cycles, (b) tamper ⇒ fused across functional resets, (c) non-replay within and across resets given the restore contract, (d) quota / mask / lag, floor interlock; randomized lockstep against the Python twin (4 seeds × 3,000 cycles, random resets and floor writes) |
| `rtl/flexheg/acg1_receiver.sv` | `[VERIFIED_IN_TOOL]` | SBY prove (MAC freshness against an abstract HMAC contract) + cover; co-simulation with the real HMAC: golden ACG1 messages, wrong tags, framing, the 15 stale-completion alignments, abort on the last byte |
| `rtl/flexheg` `cycle_auth_gate`, `cycle_guard_top`; `rtl/integration/awic_leased_top.sv` | `[VERIFIED_IN_TOOL]` | lint, synthesis, co-simulation incl. the Python → Rust → RTL chain and a power cycle of processor and gate. The AWIC behind the gated clock is simulated with `derived_clock_levels = 1` (a CXXRTL modelling choice, §7) |
| `rtl/flexheg` `vcad_meter`, `vcad_hw_telemetry`, `rcp1_pkg` | `[VERIFIED_IN_TOOL]` | SBY prove (idle rule, monotonic / no-wrap meters, partition theorem) + cover; lockstep and receipt MAC co-simulation |
| `rtl/interconnect/op_limits_gate.sv` | `[VERIFIED_IN_TOOL]` | SBY prove (incl. always-on power-off latch, power only when configured), `prove_rate` (at reduced token widths: TW 32, FRAC 4), cover; lockstep co-simulation with functional resets |
| `rtl/interconnect/link_latency_floor.sv` | `[VERIFIED_IN_TOOL]` | SBY prove + cover; lockstep co-simulation (5 configurations) |
| `firmware/flexheg` Annex C modules (`lease`, `replay`, `nvstore`, `receipt`, `flops`, state machine, simulator `REBOOT` / `NVFAULT`) | `[VERIFIED_IN_TOOL]` (host simulation) | build / no_std / clippy / fmt; 33 Rust tests; firmware-harness and end-to-end tests. The store is the RAM model `RamLeaseStore` |
| `src/hwgov/annexc` (schema v2 codecs, leases, golden vectors, gate twin, authorization server) | `[VERIFIED_IN_TOOL]` | schema / protocol / golden-file tests; Rust and RTL replay of the golden vectors; authorization-server tests incl. lease rate, validity, registry device IDs and revocation floors |
| `src/hwgov/treaty` (CCC, op limits and resume orders, registry, whitelist, compliance, FLOP tiers) | `[VERIFIED_IN_TOOL]` | Extension B / C suites, incl. the auditor's whitelist bypasses, aggregate-bandwidth and exact-set admission tests. The whitelist verifier is a heuristic |
| `src/hwgov/perimeter` (digital perimeter, auditor log, canaries, ZDR, deployment lag) | `[VERIFIED_IN_TOOL]` (software) | Extension B suite. The air gap, wire tap and HSMs are `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` |
| `src/hwgov/vcad` (accounting, classifier, disclosures and tiers 1–5, ZK ledger, auditing, pacing) | `[VERIFIED_IN_TOOL]` | Extension D suite (86 tests), incl. tier-5 coverage of every chip, anchored openings and ratios, pre-beacon population commitment, verifier scenario, in-range ZK openings |
| Rollback-protected NV store, battery-backed always-on domain, secure clock, tamper fuse, clock-gating cell, side-channel resistance of the receiver / telemetry HMAC and the ZK prover | `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` | modelled only: RAM store, separate reset asserted once, fuse environment model, RTL clock gate (`FOUNDRY_AND_LAB_HANDOFF.md` §5) |
| Verilator / Icarus lint of every RTL top | `[VERIFIED_IN_TOOL]` (lint) | Verilator 5.032 `-Wall` and Icarus 12.0 `-Wall` print nothing for any of the 30 tops (§8.2, §8.3). These are lint runs only: there are no Verilator or Icarus testbenches, and CXXRTL is the simulator |
| Source details not resolvable from the retrieved text | `[REQUIRES_SOURCE_INSPECTION]` | listed in `docs/fetched/README.md` |

No Extension A–D artifact is `[SYNTAX_CHECKED_ONLY]`. Nothing here is tapeout-ready or physically
tamper-resistant. "Verified in tool" means the RTL, firmware and Python models passed the checks above on
this host.

---

## 9. Extensions E–I — Phase 0 (2026-11-25)

New provenance tags used from here on, in addition to those of §6: `[FORMALLY_PROVED_COMPOSABLE]` (a block
contract or system theorem machine-checked in Lean and by the SMT-LIB2 / SymbiYosys checks), `[GATE_LEVEL_EQUIVALENT]`
(RTL proven equivalent to its synthesized netlist), `[CALIBRATED_SIMULATION_ONLY]` (calibrated against simulated
switching activity, not silicon), `[PROTOTYPE_CRYPTO_REQUIRES_AUDIT]` (real cryptography, not independently
reviewed), `[UNAVAILABLE_IN_ENV]` (the requested tool or PDK does not exist on this host).

**Baseline.** The branch was fast-forwarded to `claude/hw-verification-repo-unify-05601e` @ 8193de4. The worktree
had first been checked out at `main`, before `.gitattributes` existed, so 153 files were rewritten from CRLF to LF
in the working tree (the index and `git diff` unchanged). Then, before any edit:

```
wsl env HWGOV_PYTHON=/mnt/c/Users/USER/Desktop/ai-hardware-governance/.venv/Scripts/python.exe \
    HWGOV_REQUIRE_VERILATOR=1 bash scripts/verify_all.sh
```

ran from 2026-11-25T19:57:48Z to 2026-11-26T00:04:47Z and exited 0: Gate 1 13/13, Lint+ 60/60 runs clean
(Verilator 5.032 and Icarus 12.0 on 30 tops), Gate 2 28/28 (pytest 483 passed / 0 failed / 0 skipped, cargo test 33,
native C 29, all 24 SBY tasks PASS, adversarial 24/24). The run took 4 h 07 min instead of the earlier 1 h 52 min
because scratch-directory feasibility proofs ran concurrently (one SBY cover took 1 h 54 min); checkpoint runs
from here on run without concurrent solver work. The reports are archived in `reports/baseline_phase0/`.

### 9.1 Open-gap inventory

| Tag | Item | Software-solvable here? | Disposition in this phase |
|---|---|---|---|
| `[UNEXECUTED_OFFLINE]` | `netgw/pod_limiter.bpf.c` (compile + kernel load) | no: no clang / bpftool on Windows or in WSL (installing is a download that needs approval) | unchanged |
| `[UNEXECUTED_OFFLINE]` | generated `tc` / `bpftool` commands | partly: WSL has `tc` (iproute2 6.19); running them needs root and a throwaway network namespace in the WSL kernel, a system change not approved for this phase | unchanged; listed for approval |
| `[UNEXECUTED_OFFLINE]` | Verilator / Icarus *testbenches* | not a gap by design (CXXRTL is the simulator; Verilator / Icarus lint every top) | unchanged |
| `[SYNTAX_CHECKED_ONLY]` | — (no artifact carries it) | — | — |
| `[DRAFT_REQUIRES_EE_ME_REVIEW]` | OpenSCAD enclosure, Faraday rack, bandwidth switch; KiCad compliance bus, power guard, tamper-mesh monitor | no (mechanical / electrical review) | unchanged |
| `[REQUIRES_SOURCE_INSPECTION]` | six source-document items (`docs/fetched/README.md`) | no (they concern the source texts, not tooling) | unchanged |
| `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` | gate-level logical equivalence (handoff §1) | yes, with generic cells (no PDK) | Extension H: RTL-vs-netlist equivalence with Yosys `equiv_*` |
| `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` | gate-level simulation of the gated clock / exact stall (handoff §5) | partly (generic cells, no ICG timing) | Extensions F / H: gate-level CXXRTL simulation |
| `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` | fault-injection resistance of the lease gate (handoff §1, §5) | partly: RTL-level glitch model, not laser / EM | Extensions E / I: complement-shadow hardening, simulated glitches |
| `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` | side-channel resistance of tag compares and the ZK prover (handoff §5) | partly: structural constant-time and cycle-invariance checks | Extension I |
| `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` | real telemetry detection rates (handoff §4) | partly: calibration against simulated switching activity | Extension F, `[CALIBRATED_SIMULATION_ONLY]` |
| `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` | PUF, tamper sensors, battery zeroization, fuse, NV store, always-on domain, secure clock, multi-GPU TEEs, air gap / tap / HSMs, silicon, layout, DFT | no | unchanged |

### 9.2 Toolchain (probed 2026-11-25, Windows 11 and WSL Ubuntu)

| Tool | Windows | WSL Ubuntu | Used as |
|---|---|---|---|
| Lean 4 / Lake | Lean 4.33.1 and Lake 5.0.0-src+819816b via elan 4.2.4 (`lean --version` with elan's default toolchain triggered an automatic install of Lean 4.36.0 from releases.lean-lang.org during this probe; the repository pins the pre-existing 4.33.1) | absent | Extension E contracts |
| Coq (`coqc`) | absent | absent | — |
| z3 | libz3 5.3.2 (`z3-solver` wheel) through `tools/z3shim` (`z3 -smt2 -in`) | absent | SBY engine, SMT-LIB2 checks |
| Boolector, Bitwuzla | absent | absent | `[UNAVAILABLE_IN_ENV]` |
| Yosys / SBY | YoWASP Yosys 0.70 (28ba3cb92) and YoWASP SBY in the project `.venv` | absent | synthesis, CXXRTL, formal, `equiv_*` |
| EQY | absent (not shipped by YoWASP) | absent | `[UNAVAILABLE_IN_ENV]`; Yosys `equiv_*` instead |
| Verilator / Icarus | absent | 5.032 / 12.0 | Lint+ |
| OpenROAD, OpenLane, Magic, Netgen, KLayout | absent | absent | `[UNAVAILABLE_IN_ENV]` |
| PDKs (sky130, asap7, gf180) | none found (user profile and `C:\` to depth 4) | none found (filesystem to depth 6 outside `/mnt`) | `[UNAVAILABLE_IN_ENV]`; generic CMOS cells |
| Rust | cargo 1.100.0, rustc 1.100.0 (MSVC host) | absent | firmware, `zk_vcad` |
| Offline Cargo cache | 24 crates: block-buffer, cfg-if, cpufeatures, crypto-common, curve25519-dalek 4.1.3, curve25519-dalek-derive, digest, ed25519, ed25519-dalek 2.2.0, generic-array, hkdf, hmac, proc-macro2, quote, rustc_version, semver, sha2 0.10.9, signature, subtle 2.6.1, syn, typenum, unicode-ident, version_check, zeroize 1.9.1 | — | no `ark-groth16`, `halo2`, `winterfell`, `plonky2/3`, `bulletproofs`, `merlin`, `p256`: `zk_vcad` uses Ristretto255 from curve25519-dalek |
| Python | 3.12.10 + `.venv` (pytest 8.1.1, mypy 2.4.1, ruff 0.17.5, numpy 2.5.2, scipy 1.18.1, sympy 1.14.0, cryptography 43.0.1, jsonschema 4.26.0, pyslang 12.1.0) | 3.14.4 (unused) | everything Python |
| Other | MSVC 14.44, KiCad 10, OpenSCAD 2021.01 | gcc 15.2.0, `tc` (iproute2 6.19.0, libbpf 1.6.3), kernel 6.18.33.2 | as before |

**Verilator `-Werror`.** The requested `verilator --lint-only -Wall -Werror` is rejected by Verilator 5.032
(`%Error: Invalid option: -Werror... Suggested alternative: '-Werror-'`, exit 1; `--Werror` likewise); that
release only knows the per-message form `-Werror-<MSG>`. Without `-Wno-fatal`, `--lint-only -Wall` already exits
non-zero on any warning: an 8-to-4-bit assignment probe gave `%Warning-WIDTHTRUNC` and exit 1. Lint+ therefore runs
`verilator --quiet --lint-only -Wall` and also fails a top on any output at all. That is at least as strict as
`-Wall -Werror`.

**Feasibility probes (scratch directory, before any repository edit).** Lean 4.33.1 builds a probe project
offline with `omega`, `bv_decide` and `decide`. Yosys `equiv_make` + `equiv_simple` + `equiv_induct` +
`equiv_status -assert`, after `async2sync; dffunmap` on both sides, proved `cycle_lease_core` equivalent to its
`synth -flatten; abc -g cmos2` netlist read back with `read_verilog -icells` (10,410 cells, 35,340 estimated
transistors; 1,496 of 1,496 `$equiv` cells proven in 180 s). Replacing the inverter that drives `tamper_fused` by a
NOR with `floor_ruleset[31]` left exactly that `$equiv` cell unproven and `equiv_status -assert` exited 1. The
CXXRTL runtime bundled with YoWASP Yosys contains the VCD C API (`cxxrtl_capi_vcd.h`).

### 9.3 Checkpoint E — compositional contract layer `[FORMALLY_PROVED_COMPOSABLE]`

```
wsl env HWGOV_PYTHON=/mnt/c/Users/USER/Desktop/ai-hardware-governance/.venv/Scripts/python.exe \
    HWGOV_REQUIRE_VERILATOR=1 bash scripts/verify_all.sh
```

ran from scratch from 2026-11-26T02:38:48Z to 04:56:24Z (2 h 18 min) and exited 0. Results:

* Gate 1: 13/13 (slang 33 tops 0/0, Yosys generic 28 tops and Xilinx 7 tops with 0 warnings, ruff, ruff format,
  mypy 148 files, cargo build / no_std / clippy / fmt, MSVC C, OpenSCAD, KiCad ERC).
* Lint+: 66/66 runs clean, Verilator 5.032 and Icarus 12.0 on 33 tops.
* Gate 2: 38/38:
  * pytest 539 passed / 0 failed / 0 skipped;
  * cargo test 33, native C 29;
  * Lean 20 root theorems, standard axioms only; SMT-LIB2 21/21 expected verdicts;
  * all 32 SBY tasks PASS;
  * adversarial checklist 25/25 items (1–21 and 31–34) covered by passing tests and proofs.

Reports: `reports/checkpoint_e/`.

| Extension E job | Task | Result | Time |
|---|---|---|---|
| `guaranteeable_mem_ctrl` | prove / cover | PASS / PASS | 93 s / 32 s |
| `conf_net_logger` | prove / cover | PASS / PASS | 17 s / 19 s |
| `cycle_lease_core` (now with the gate's port contract asserted) | prove / cover | PASS / PASS | 145 s / 18 s |
| `cycle_auth_gate` (GATE.Gkey, new) | prove / cover | PASS / PASS | 17 s / 10 s |
| `gov_compose` (C1–C3, assume-guarantee) | prove / cover | PASS / PASS | 55 s / 90 s |

The assume-guarantee cut (ARCHITECTURE §17.4) replaced a monolithic composed proof that did not converge in
more than 10 minutes. Its soundness rests on three checked facts:

1. the contract text is asserted of the real core (`cycle_lease_core:prove`);
2. the composed proof reads no gate RTL (`test_gate_port_contract_is_asserted_by_the_core_and_assumed_by_the_abstraction`);
3. the contract ports are the core's own nets (`test_gate_contract_ports_are_the_core_ports`; a planted glue gate
   is detected).

The cut is not vacuous: in scratch copies of the contract, dropping the countdown clause gives a BMC
counterexample to the budget equation at step 3, and dropping "no acceptance under tamper" gives a C3
counterexample at step 1. The composed cover reaches all 12 cover statements of the model within 14 steps.

### 9.4 Checkpoint F — counter-to-power calibration `[CALIBRATED_SIMULATION_ONLY]`

The same command ran from scratch from 2026-11-26T16:25:36Z to 18:44:42Z (2 h 19 min) and exited 0
(`verify_all.sh` now also removes `build/gatelevel` and `build/power` and runs `cargo clean` in `tools/gatesim`,
so the netlist, the simulator and all 100 calibration windows are rebuilt). Results:

* Gate 1: 16/16 (slang 35 tops 0/0, Yosys generic 30 tops and Xilinx 7 tops with 0 warnings, ruff, ruff format
  158 files, mypy 163 files, firmware cargo build / no_std / clippy / fmt, `tools/gatesim` build / clippy `-D
  warnings` / fmt, MSVC C, OpenSCAD 3/3, KiCad ERC 3/3).
* Lint+: 70/70 runs clean, Verilator 5.032 and Icarus 12.0 on 35 tops.
* Gate 2: 42/42:
  * pytest 570 passed / 0 failed / 0 skipped;
  * cargo test 33 (firmware), 5 (`tools/gatesim`), native C 29;
  * power calibration accepted (below);
  * Lean 20 root theorems, standard axioms only; SMT-LIB2 21/21 expected verdicts;
  * all 34 SBY tasks PASS, among them `act_tile` prove (311 s, k-induction with the production 64-bit counters)
    and cover (27 s);
  * adversarial checklist 26/26 items (1–21, 23 and 31–34) covered by passing tests and proofs.

Reports: `reports/checkpoint_f/` (with `power_calibration.{json,md}`).

| Model (pre-registered schedule) | Train median | CV median | Held-out median | Held-out max |
|---|---|---|---|---|
| 0 nameplate (static TDP x time) | 26.95 % | – | 27.01 % | 333.32 % |
| 1 utilisation | 3.33 % | 3.66 % | 2.92 % | 12.13 % |
| 2 events | 1.62 % | 1.77 % | 1.43 % | 11.47 % |
| **3 clock gating and stalls (selected by 5-fold CV on the training seeds)** | 0.47 % | 0.49 % | **0.36 %** | 1.82 % |
| 4 full | 0.48 % | 0.52 % | 0.41 % | 1.84 % |

Train seeds 1–10 and held-out seeds 101–110 are disjoint; the held-out seeds never enter fitting or selection.
The residual-detector tolerance is fixed from the training errors (6 %). Disguised training that the counters do
not see raises the metered energy above the counter prediction by +108.3 % (a hidden training netlist on the
rail of a serving tile) and +486.7 % (next to a "fake idle" tile); training declared as inference is caught by
its counter signature instead. At this checkpoint those two residuals came from a development script and were
not in any report; the tests asserted only that they exceed the tolerance (audit finding F11, §9.8). From the
post-fix run on, Gate 2's `power_calibration` step measures both and records them in
`reports/power_calibration.md` (§9.9). All of this is pre-silicon simulation on generic gates with
`specs/power_model.json` energies: it shows the method, not a silicon calibration
(`[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` for the real one).

One defect was found and fixed during integration: the net-for-net comparison of `tools/gatesim` with the CXXRTL
model of the same netlist failed on one net, `_13164_`, an enumerated net that only aliased another. Yosys'
`opt_clean` treats `_N_` names as internal and deleted it from the CXXRTL reference. The reference flow now
marks every netlist wire `keep` before techmapping (recipe `gate-cxxrtl-2`), and the comparison holds on every
net.

### 9.5 Checkpoint G — verification-native tile, architecture-agnostic CCC, hardware-R&D classification

The same command ran from scratch from 2026-11-26T21:17:53Z to 2026-11-27T00:23:42Z (3 h 06 min; other work
shared the machine) and exited 0. Results:

* Gate 1: 16/16 (slang 38 tops 0/0, Yosys generic 33 tops and Xilinx 7 tops with 0 warnings, ruff, ruff format
  168 files, mypy 173 files, the firmware and `tools/gatesim` cargo checks, MSVC C, OpenSCAD 3/3, KiCad 3/3).
* Lint+: 76/76 runs clean, Verilator 5.032 and Icarus 12.0 on 38 tops (`fp32_add`, `fp32_from_int` and
  `verif_native_tile` added).
* Gate 2: 44/44:
  * pytest 604 passed / 0 failed / 0 skipped;
  * cargo test 33 + 5, native C 29;
  * power calibration unchanged (held-out median 0.36 %);
  * Lean 20, SMT 21/21;
  * all 36 SBY tasks PASS, among them `verif_native_tile` prove (42 s) and cover (449 s);
  * adversarial checklist 29/29 items (1–21, 23–26 and 31–34).

Reports: `reports/checkpoint_g/`.

One RTL defect was found and fixed before the run. The randomized lockstep of `verif_native_tile` against its
Python twin diverged in the nondeterministic mode: at the first MAC the RTL summed only two of the four lanes.
The order select `f[2'(k) + start]` was elaborated by Yosys without the 2-bit wrap, so two lane indices fell
outside the array and read as zero. The fixed-order tests could not see it (`start = 0` never wraps), and the
first formal property only covered the fixed order. Three changes followed:
* the RTL now assigns `(k + start) mod 4` to a 2-bit net per position;
* the proof gained a clause, valid in both modes, that restates the rotation as an explicit table;
* a scratch copy with the original expression fails that clause in 24 s.

The lockstep, the nondeterministic-mode and the DiFR tests pass on the fixed RTL.

### 9.6 Checkpoint H — gate-level equivalence, overhead, zero-knowledge VCAD proofs

The same command ran from scratch twice. No file changed between the two runs.

* **First run** (2026-11-27T07:02:01Z to 16:52:16Z): exit 1, with one failing check and the checklist item that
  depends on it.
  * `sby_awic_batch_gate_cover` was killed by its 3,600 s per-task limit, reported as 8,469 s. In SBY's own log
    the engine reached both cover statements in 16 s and finished PASS. A Yosys `prep` step that normally takes
    seconds spanned 1 h 56 min.
  * The run started at night and the computer idle-slept. Checklist item 6 failed with the cover.
  * Everything else passed: Gate 1 19/19, Lint+ 76/76, pytest 626 passed and the other 46 Gate 2 checks.
* **Second run** (2026-11-27T16:57:57Z to 2026-11-28T01:12:22Z, 8 h 14 min): exit 0. The computer was kept awake
  by the app's keep-awake and by a per-process "system required" power request that ended with the run.

Results of the second run:

* Gate 1: 19/19, all with 0 errors and 0 warnings:
  * slang on 38 tops;
  * Yosys generic on 33 tops and Xilinx on 7 tops;
  * ruff, ruff format (177 files) and mypy (182 files);
  * the firmware, `tools/gatesim` and `tools/zk_vcad` cargo build / clippy `-D warnings` / fmt;
  * MSVC C, OpenSCAD 3/3, KiCad 3/3.
* Lint+: 76/76 runs clean, Verilator 5.032 and Icarus 12.0 on 38 tops.
* Gate 2: 47/47.
  * `gate_level` (3,801 s) ran the seven proofs and the three planted edits concurrently (below).
  * pytest: 626 passed, 0 failed, 0 skipped.
  * cargo test: 33 (firmware), 5 (`tools/gatesim`), 20 (`tools/zk_vcad`); native C 29.
  * `zk_vcad` bench, Statement 1 (12 chips, 64-bit slacks): 24,864 B, prove 160 ms, verify 80 ms.
  * `zk_vcad` bench, Statement 2 (24 executions, 40-bit slacks): 126,720 B, prove 791 ms, verify 325 ms.
  * Power calibration unchanged: held-out median 0.36 %, max 1.82 %.
  * Lean 20, SMT 21/21; all 36 SBY tasks PASS.
  * Adversarial checklist: 31/31 items (1–21, 23–28 and 31–34).

The wall time is long. Two calibration tests that took 36 s and 362 s at checkpoint G each spanned about two
hours in this run. The host was evidently suspended or starved during them, despite the power request (a closed
lid or a manual sleep overrides it). No result depends on wall time.

Reports: `reports/checkpoint_h/`, including `gate_level.{json,md}` and `zk_vcad_bench.{json,md}`.

| Proof (ten Yosys runs at once) | Pairs | Proven | Seconds |
|---|---|---|---|
| `cycle_auth_gate` around its SHA-256 leaf | 11,089 | 11,089 | 3,008 |
| `vcad_hw_telemetry` around its SHA-256 leaf | 11,447 | 11,447 | 3,505 |
| `verif_native_tile` around its two binary32 leaves | 2,294 | 2,294 | 1,904 |
| `sha256_core` (in the gate) against its RTL | 2,638 | 2,638 | 2,661 |
| `sha256_core` (in the telemetry) against its RTL | 2,638 | 2,638 | 2,671 |
| `fp32_add` (in the tile) against its RTL | 408 | 408 | 62 |
| `fp32_from_int` (in the tile) against its RTL | 34 | 34 | 13 |

| Planted edit of `cycle_auth_gate` | Checked by | Verdict | Unproven pairs |
|---|---|---|---|
| one gate on the tamper latch's input | against the signed-off netlist | rejected | `u_core.tamper_q`, `tamper_fuse_burn` (3) |
| 156-gate trigger trojan on `tamper_fused` | against the signed-off netlist | rejected | `tamper_fused` (1) |
| one gate in the SHA-256 round (`t1_a`) | leaf proof | rejected | `t1_a` and its downstream sums (7) |

The base-case co-simulation passes for all three blocks: from reset, on 2,000 random cycles, every output of the
netlist (`gatesim`) equals the RTL's (CXXRTL). Overhead figures are in ARCHITECTURE §20.2.

Bringing the compositional flow up found these problems (none reached a checkpoint; each is fixed):

* **Kept leaves not flattened.** `flatten` does not inline a module marked `keep_hierarchy`, so the first "flat"
  netlists still held the kept leaves and the proof stopped on a cell with no SAT model. Synthesis now unmarks
  the kept modules before writing the hierarchical netlist and flattening (recipe `keep-3`).
* **Pairs that proved nothing.** `rename -enumerate` gave every gate inside the kept leaves a public `_N_` name,
  and `equiv_make` paired some 13,000 groups of leaf-internal nets. They were identical on both sides, so they
  proved nothing, and `equiv_simple` would have run for hours. Kept modules keep private internal names.
* **Two copies of every adder.** Yosys' SAT encoding gives each copy of a net its own variable: two copies of
  the same SHA-256 leaf were proven equal bit by bit, at 10–20 s per bit. Each leaf instance is now cut out of
  the block proof (`expose -evert`). A probe that drives a leaf from the wrong net is rejected on the leaf's
  input pins.
* **Arithmetic as one cone.** SAT did not prove the binary32 adder's netlist against its RTL with the datapath as
  one cone (the probe never finished). With every datapath step a kept net, the proof takes about 40 s, and the
  SHA-256 core takes 14–40 min (load-dependent).
* **Narrowed wires.** In the first telemetry run, 32 pairs stayed unproven on the MAC message path and the
  receipt read port. `wreduce` had narrowed the 1,408-bit snapshot register to 1,407 bits (a constant top bit).
  `equiv_make` skips same-named wires of unequal width without a message, so the whole snapshot was unpaired.
  Narrowed wires are now split into bits on both sides. That left 4 pairs on the trimmed bit itself, a gold
  flip-flop with no partner and so free in the induction. The snapshot register is now kept at full width
  (`(* keep *)`); only the combinational `body` is still narrowed and split.
* **Undefined part-select.** The MAC byte select read past the snapshot in unreachable states (index 176–255),
  where the RTL is `x`. It is guarded like the read port.
* **Merged registers.** In the first tile run, the 32 bits of `w_q` stayed unproven. Synthesis had merged
  `pending_q` and the memory's `rvalid_q`, which always hold equal values, into one flip-flop. `equiv_simple
  -seq 1` proved both pairs and so removed them from the induction's hypothesis, and nothing then related the
  two gold registers. `equiv_simple` now runs `-seq 0`, so every register pair stays in the hypothesis.
* **Hierarchy records in the flat netlist.** Yosys 0.70's `flatten` leaves a `$scopeinfo` cell for every
  inlined instance. They carry no logic, but the gate-level simulator rightly refuses unknown cell types, so the
  co-simulation and the trojan's random simulation failed. The flat netlist now drops them. The hierarchical
  netlist, which the proofs hash, is byte-identical, so the verdicts stand.
* **Undriven names.** SystemVerilog function arguments and locals survive synthesis as undriven names with `x`
  bits. The simulator's exporter refused them although no cell uses them; it now skips such names (ports and cell
  pins are still checked strictly).
* **Trojan names.** The trojan builder named each added gate and its output wire alike. A Yosys module has one
  name space for wires and cells, so the netlist did not load. The wires now have their own names.
* **Parser.** `equiv_status` prints multi-bit pairs as `\net_gold [i] \net_gate [i]`, and the parser missed
  them. The verdict was unaffected, because it also checks the counts, but the unproven names were incomplete.
  The parser now also checks that the number of listed pairs matches the count.

### 9.7 Checkpoint I — fault injection, side channels, the multi-cluster drill

The same command ran from scratch once, from 2026-11-28T01:19:29Z to 03:58:19Z (2 h 39 min), and exited 0. It
checked the Extension I code as it stood before the audit of §9.8. Results:

* Gate 1: 19/19, all with 0 errors and 0 warnings:
  * slang on 38 tops;
  * Yosys generic on 33 tops and Xilinx on 7 tops;
  * ruff, ruff format (183 files) and mypy (188 files);
  * the firmware, `tools/gatesim` and `tools/zk_vcad` cargo build / clippy `-D warnings` / fmt;
  * MSVC C, OpenSCAD 3/3, KiCad 3/3.
* Lint+: 76/76 runs clean, Verilator 5.032 and Icarus 12.0 on 38 tops.
* Gate 2: 47/47:
  * `gate_level` (2,038 s): the three block proofs and four leaf proofs of §9.6, all pairs proven; 3/3 planted
    edits rejected;
  * pytest 641 passed, 0 failed, 0 skipped;
  * cargo test 33 (firmware), 5 (`tools/gatesim`), 20 (`tools/zk_vcad`); native C 29;
  * `zk_vcad` bench: Statement 1 24,864 B, prove 85 ms, verify 48 ms; Statement 2 126,720 B, prove 408 ms,
    verify 213 ms;
  * power calibration unchanged: held-out median 0.36 %, max 1.82 %;
  * Lean 20, SMT 21/21; all 36 SBY tasks PASS;
  * adversarial checklist 34/34 items (1–34).

Reports: `reports/checkpoint_i/`. The audit of §9.8 then found defects that these checks did not catch; their
fixes are checked by the runs of §9.9 and §9.10, not by this one.

### 9.8 Gate 3 for Extensions E–I: fresh-context adversarial audit and fixes

A subagent with no prior context audited every Extension E–I artifact against its claims. It made no edits in the
repository and ran its probes in a copy, one heavy job at a time. It reported **14 findings**: 2 high, 5 medium,
4 low and 3 informational. All 14 are addressed: F1–F10 and two parts of F14 by code, F11–F13 and the rest of F14
by correcting the documents.

For most findings the auditor's reproduction is the evidence of the defect, and the new tests ran against the
fixed code only. Three were also observed here before the fix:
* **F2.** `test_the_sat_proof_alone_cannot_see_a_clock_pin` runs the bare SAT proof on a small design and asserts
  that it accepts a flip-flop moved to another clock.
* **F6.** The compiled decoder's conditional jumps on secret bits were confirmed in the x86-64 assembly. In
  development runs (not recorded by any report), the unfixed decoder's timing gave Welch |t| between 9.3 and 16.6
  at 2,000 samples.
* **F11.** Each figure was compared with the checkpoint records.

| # | Severity | Defect (auditor's evidence) | Fix | Regression evidence (checklist item) |
|---|---|---|---|---|
| F1 | high | `zk_vcad` Statement 2 had no chip registry: a chip's period receipt left out together with its executions, or an empty statement, still verified | `LagStatement` carries the registry; every registered chip must report exactly one period receipt, an unregistered or duplicate chip is refused, and the registry is absorbed into the transcript (domain tag `...-LAG-v2`); codec and Python bridge carry it; the verifier must compare the registry with its own (ARCHITECTURE §20.3) | Rust `statement2_a_withheld_chip_or_an_empty_disclosure_is_rejected`; `test_a_withheld_chip_fails_statement_2` (#28) |
| F2 | high | Yosys' SAT model ignores flip-flop clock pins: `cycle_lease_core` with the tamper latch clocked from `floor_we`, or on the falling edge, was proven "equivalent" | `equivalence.structural_offenders` runs before every block, leaf and netlist-to-netlist proof: every flip-flop clocked straight from `clk` on the rising edge, every kept leaf fed `clk`, no latch or unknown cell; new trap `tamper_latch_clock` | `test_the_sat_proof_alone_cannot_see_a_clock_pin`, `test_a_flip_flop_moved_to_another_clock_is_rejected`, `test_the_signed_off_netlists_pass_the_structural_clock_check`; trap `tamper_latch_clock` (#27) |
| F3 | medium | the always-on tamper latch was one flip-flop: one glitch cleared it before the fuse burned, and a warm reset re-armed the gate. The test driver burned the fuse one tick after the request, so the campaign could not see this | the latch is a complementary pair (`tamper_q`, `tamper_n_q`); a disagreeing pair reads as latched and heals into the latched encoding; the burn request is the latched value; formal invariant on the pair; the driver models a fuse that needs several cycles of request; the campaign flips both latch bits (264 bits) | `cycle_lease_core:prove`; `test_a_fault_on_the_tamper_latch_never_withdraws_the_burn_request` (both flip-flops, fuse latency 8); `test_single_bit_flip_campaign_on_every_protected_bit` (#22) |
| F4 | medium | the architecture-agnostic CCC rules floored per-die memory and MAC-TOPS shares of loosely linked dies: a 256-die package with 128 GB counted 0 GB per die | `split_exactly`: integer per-die shares that add up exactly to the package | `test_per_die_shares_add_up_exactly_to_the_package` (#25) |
| F5 | medium | a declared class without reference runs (SAFEGUARD_MONITOR, INTERNAL_INFERENCE_NONCAP, NARROW_PRODUCT_DEV) only warned, so training declared as one of them was not flagged | a missing envelope is a violation for every class outside `QUOTA_GATED_CLASSES`, the classes the silicon quota-gates | `test_training_declared_as_any_class_outside_the_quota_gate_is_a_violation`, `test_an_honest_window_of_a_class_without_reference_runs_still_fails_closed`, `test_the_exempt_classes_are_exactly_the_ones_silicon_quota_gates` (#23) |
| F6 | medium | the PUF helper-data encoder and decoder branched on secret bits in the compiled firmware (`set_bit`'s if / else; LLVM also turned a mask-only majority back into a branch) | bits pass as `subtle::Choice` into `conditional_select`, the majority uses `ct_gt`; `overflow-checks = false` for `subtle` alone (its negation otherwise compiled to a never-taken branch on the secret bit) | `test_compiled_puf_decoder_branches_only_on_its_loop_counter`; `test_puf_reconstruction_timing_is_noise_bounded_and_the_branchy_control_is_not` (#29) |
| F7 | medium | the drill's power, canary and suspend-line steps were not driven by its RTL nodes: separate tile simulations, a suspend line poked by the test, any `ERR` accepted | each node's `act_tile` runs behind its own gate (the gate's `exec_en` and the work dispatched), its ACT1 receipts carry the node's chip ID, lease and telemetry key; the suspend pin follows the firmware's verified suspension state (its `STATUS`); a misaddressed order must fail with `ERR WrongDevice` and the never-used lease with `ERR Revoked`, and a lease issued after the orders, at their floor, resumes compute. The canary ledger is still written by the drill, playing the lab (stated in the test) | `test_three_cluster_treaty_drill` (#30) |
| F8 | low | the fault campaign's trials ended before the lease did, so "no cycle beyond the lease" could not fail; the "clock glitches" were whole extra clock periods | every trial runs past the lease's end; the test is named for what it models, extra clock edges | `test_single_bit_flip_campaign_on_every_protected_bit`, `test_extra_clock_edges_only_consume_lease_cycles` (#22) |
| F9 | low | the `zk_vcad` range prover computed `commitment - G` only for 0-bits and branched on secret slack bits | every bit-dependent value is chosen with a constant-time select over both computed branches (six `conditional_select`s); the documents say the compiled prover's timing is not measured | `test_zk_range_prover_never_branches_on_a_secret_bit` (source level, #29) |
| F10 | low | ACT1 freshness: `receipt.delta` accepted any increasing sequence number, with no lease or consecutiveness check, and an operator-chosen long window diluted a hidden burst below the 6 % tolerance | `delta` requires one chip, one authorization and consecutive sequence numbers (a withheld receipt shows as a gap); the residual check takes the auditor's fixed 1,024-cycle window and refuses any other length. ACT1 still has no reset epoch (THREAT_MODEL §8.4) | `test_act1_receipts_are_bit_exact_and_verify` (another lease, a gap); `test_hidden_work_diluted_in_a_longer_window_is_refused_by_its_length` (#23) |
| F11 | low | figures not in any record: ARCHITECTURE's zk bench timings, the +108.3 % / +486.7 % residuals, the ct-bench t-values; "2^32 receipts" against `MAX_RECEIPTS = 2^20`; "perfectly hiding" | timings cited from the post-fix run's report; the residuals measured and recorded by Gate 2's `power_calibration` step; t-values replaced by the bounds the tests assert; "at most 2^20 receipts"; hiding stated as computational | `reports/zk_vcad_bench.md` and `reports/power_calibration.md` of §9.9 |
| F12 | info | the Lean / SMT MMIO non-interference holds by construction (`Sys.gateIn` reads only the warm reset) and for one step; GATE.Gd cites Lean / SMT evidence that covers its quota clause only | the registry texts (`specs/gov_contracts.json`) and ARCHITECTURE §17 state both scopes; the mask and lag clauses rest on `cycle_lease_core:prove` | documents |
| F13 | info | the equivalence base-case caveat was too conservative: resets are free inputs of the induction, so reset values are inside the proof | ARCHITECTURE §20.1 / §20.4 and THREAT_MODEL §8.6 corrected: only the state before the first reset is co-simulated | documents |
| F14 | info | (a) `verif_native_tile` kept its LFSR across a tenant switch; (b) `cover (denied)` witnesses any refusal, not another tenant's region; (c) after a tamper, memory and logger buffers clear only at an enabled edge, and the host holds the enables; (d) the overhead table left out three governance blocks and did not say how the netlists were made | (a) LFSR reseeded to `LFSR_SEED` on a wipe, with a formal assertion; (b) comment and documents corrected; (c) documented: data stays unreadable through the controller, egress and logging are blocked combinationally (ARCHITECTURE §17.2–§17.3, THREAT_MODEL §8.3); (d) all five governance blocks are in the table, which marks the three equivalence-proven netlists and states the recipe | `verif_native_tile:prove`, `test_a_tenant_switch_reseeds_the_reduction_order` (#24); `test_report_on_the_synthesized_blocks` |

Two further corrections came out of the fixes. The overhead module and its report had called every netlist "the
netlist the proofs sign off"; only the three equivalence-checked blocks are. THREAT_MODEL §8.7 now analyses, register
by register, a single fault in each register that has no shadow (the RTL header points there).

**What the auditor tried and could not break.**
* `gov_compose` is not vacuous for three RTL mutants (raw-issue bypass, memory `req_auth` bypass, logger tamper
  mask): each fails or is counted as a failure.
* The assume-guarantee cut is sound.
* Yosys `equiv_induct` rejects an inverted output, a widened port and a constant clock. Unpaired or renamed
  registers can only cause false alarms, and the leaf cut is sound given the shared leaf netlist.
* The power calibration does not leak held-out data. Statement 1 rejects forged, altered, foreign, duplicate and
  missing receipts.
* The DiFR bound argument holds, and the fault injector really overwrites committed state.
* Tests #1–#20 did not regress, and the Lean sources contain no `sorry`, `axiom` or `native_decide`.

### 9.9 Post-fix run: `scripts/verify_all.sh` from scratch after every fix

```
wsl env HWGOV_PYTHON=/mnt/c/Users/USER/Desktop/ai-hardware-governance/.venv/Scripts/python.exe \
    HWGOV_REQUIRE_VERILATOR=1 bash scripts/verify_all.sh
```

- **Run.** From 2026-12-03T15:47:13Z to 2026-12-03T17:39:15Z (1 h 52 min), exit code 0.
  Every fix of §9.8 was in. The documents were complete except for this run's figures and the publication
  note of §9.10, both added after it; nothing in the repository changed while it ran.
- **An earlier attempt, not counted.** During the first post-fix run, launched at 2026-12-02T21:22:53Z, the
  laptop's lid was closed. Windows put the computer into Modern Standby, which throttles desktop processes, and
  `op_limits_gate:prove_rate` hit its time limit after 26,330 s of wall-clock time (503 s in this run). The
  computer then shut down uncleanly before the run finished. Every other check it reached (Gate 1, Lint+ and 44
  of Gate 2's 47) passed. Its log is `reports/postfix/verify_all_interrupted.log`. Before this run the module
  comment of `tools/zk_vcad/src/pedersen.rs` was corrected (hiding is computational, §9.8 F11), and the computer
  was kept awake and on mains power throughout.
- **Clean start.** `build/{cxxrtl,synth,formal,netgw,lean,gatelevel,power,equiv}` and `formal/contracts/.lake`
  were removed, and `cargo clean` ran in `firmware/flexheg`, `tools/gatesim` and `tools/zk_vcad`, so every
  CXXRTL model, synthesis run, netlist, proof, calibration window and Rust artifact was rebuilt. Not removed:
  `build/ct_asm`, the assembly listing the side-channel test reads, which cargo rebuilds whenever the firmware
  source changes.
- **Records.** `reports/postfix/`: `verify_all.log`, `gate{1,2}.{md,json}`, `gate_level.{md,json}`,
  `power_calibration.{md,json}`, `zk_vcad_bench.{md,json}`, `pytest-junit.xml`; the per-check logs in
  `reports/logs/` are overwritten by every run.

**Gate 1 — 19/19 PASS**, every check with 0 errors and 0 warnings

| Check | Command | Observed | Seconds |
|---|---|---|---|
| `slang` | `pyslang -Weverything (hwgov.eda.lint) on every RTL top` | 39 tops, 0 errors, 0 warnings | 49.5 |
| `yosys_generic` | `yowasp-yosys synth + check -assert + no-latch` | 34 tops, 0 failing, 0 warnings | 1,077.5 |
| `yosys_xilinx` | `yowasp-yosys synth_xilinx -family xc7` | 7 tops, 0 failing, 0 warnings | 308.6 |
| `ruff_check` | `python -m ruff check src tests tools` | rc=0; All checks passed! | 0.6 |
| `ruff_format` | `python -m ruff format --check src tests tools` | rc=0; 183 files already formatted | 0.5 |
| `mypy` | `python -m mypy src tests tools/verify.py` | rc=0; 188 files clean | 3.1 |
| `cargo_build` | `cargo build --release` | rc=0; 0 warnings | 34.0 |
| `cargo_build_no_std` | `cargo build --release --no-default-features --lib` | rc=0; 0 warnings | 3.0 |
| `cargo_clippy` | `cargo clippy --all-targets -- -D warnings` | rc=0; 0 warnings | 19.2 |
| `cargo_fmt` | `cargo fmt --check` | rc=0; 0 warnings | 1.1 |
| `gatesim_build` | `cargo build --release --offline (tools/gatesim)` | rc=0; 0 warnings | 6.2 |
| `gatesim_clippy` | `cargo clippy --all-targets --offline -- -D warnings (tools/gatesim)` | rc=0; 0 warnings | 1.8 |
| `gatesim_fmt` | `cargo fmt --check (tools/gatesim)` | rc=0; 0 warnings | 0.5 |
| `zk_vcad_build` | `cargo build --release --offline (tools/zk_vcad)` | rc=0; 0 warnings | 27.5 |
| `zk_vcad_clippy` | `cargo clippy --all-targets --offline -- -D warnings (tools/zk_vcad)` | rc=0; 0 warnings | 19.4 |
| `zk_vcad_fmt` | `cargo fmt --check (tools/zk_vcad)` | rc=0; 0 warnings | 0.5 |
| `msvc_c` | `cl /std:c11 /W4 /WX netgw/test_tb_core.c netgw/tb_dll.c` | 2 translation units, 0 warnings | 13.2 |
| `openscad` | `openscad --hardwarnings -o <model>.stl + STL validator` | 3/3 models render cleanly as valid solids | 72.9 |
| `kicad_erc` | `kicad-cli sch erc --severity-all + netlist export/compare` | 3/3 schematics clean, 0 ERC violations | 9.2 |

**Lint+ — 78/78 runs clean.** Verilator 5.032 (`--quiet --lint-only -Wall`) and Icarus
Verilog 12.0 (`-g2012 -Wall -o /dev/null`) on 39 tops; every run exited 0 and printed nothing.

**Gate 2 — 47/47 PASS**

| Check | Command | Observed | Seconds |
|---|---|---|---|
| `gate_level` | `yosys equiv_make/equiv_simple/equiv_induct/equiv_status -assert + overhead (reports/gate_level.md)` | cycle_auth_gate 11089/11089, vcad_hw_telemetry 11447/11447, verif_native_tile 2294/2294 pairs proven; leaves: cycle_auth_gate/sha256_core 2638/2638, vcad_hw_telemetry/sha256_core 2638/2638, verif_native_tile/fp32_add 408/408, verif_native_tile/fp32_from_int 34/34; 4/4 planted edits rejected | 1,180.2 |
| `pytest` | `python -m pytest -q --junitxml reports/pytest-junit.xml` | 663 passed, 0 failed, 0 errors, 0 skipped | 1,859.7 |
| `cargo_test` | `cargo test --release` | 34 passed, 0 failed | 11.8 |
| `gatesim_test` | `cargo test --release --offline (tools/gatesim)` | 5 passed, 0 failed | 7.8 |
| `zk_vcad_test` | `cargo test --release --offline (tools/zk_vcad)` | 21 passed, 0 failed | 16.0 |
| `zk_vcad_bench` | `zk-vcad bench 12 2 64 40 5 (reports/zk_vcad_bench.md)` | quota: 24864 B, prove 144 ms, verify 84 ms; lag: 126720 B, prove 861 ms, verify 448 ms | 8.1 |
| `native_tb_core` | `build/netgw/test_tb_core.exe` | 29 passed, 0 failed | 8.4 |
| `power_calibration` | `hwgov.power.calibrator on the calibration set (reports/power_calibration.md)` | 100 windows; selected iteration 3; held-out median 0.36 % (max 1.82 %); nameplate 27.0 %; hidden-training residual disguised +108.3 %, fake-idle +486.7 % (tolerance 6 %) | 15.3 |
| `lean_contracts` | `lake build + #print axioms (formal/contracts)` | 20 root theorems, standard axioms only | 76.0 |
| `smt_contracts` | `z3 -smt2 -in < formal/contracts/smt/*.smt2` | 21/21 checks as expected | 24.2 |
| `adversarial_1_34` | `map items 1-34 onto JUnit + SBY results` | 34/34 items covered by passing tests/proofs | 0.0 |
| SymbiYosys (36 tasks) | `python -m hwgov.eda.formal <job>` (prove = k-induction, cover = BMC) | 36/36 PASS: `awic_weight_auth_prove` 12 s, `awic_weight_auth_cover` 8 s, `awic_batch_gate_prove` 8 s, `awic_batch_gate_cover` 19 s, `awic_core_prove` 15 s, `awic_core_cover` 103 s, `awic_top_prove` 25 s, `flexheg_zeroize_fsm_prove` 10 s, `flexheg_zeroize_fsm_cover` 8 s, `monotonic_counter_prove` 10 s, `monotonic_counter_cover` 9 s, `pod_rate_limiter_prove` 246 s, `pod_rate_limiter_cover` 9 s, `cycle_lease_core_prove` 81 s, `cycle_lease_core_cover` 12 s, `cycle_auth_gate_prove` 7 s, `cycle_auth_gate_cover` 8 s, `acg1_receiver_prove` 8 s, `acg1_receiver_cover` 10 s, `vcad_meter_prove` 278 s, `vcad_meter_cover` 9 s, `link_latency_floor_prove` 10 s, `link_latency_floor_cover` 4 s, `op_limits_gate_prove` 4 s, `op_limits_gate_prove_rate` 502 s, `op_limits_gate_cover` 8 s, `guaranteeable_mem_ctrl_prove` 10 s, `guaranteeable_mem_ctrl_cover` 13 s, `conf_net_logger_prove` 6 s, `conf_net_logger_cover` 8 s, `act_tile_prove` 169 s, `act_tile_cover` 7 s, `verif_native_tile_prove` 10 s, `verif_native_tile_cover` 53 s, `gov_compose_prove` 18 s, `gov_compose_cover` 38 s | 1,749.1 |

JUnit totals: 663 tests, 0 failures, 0 errors, 0 skipped.

**Gate-level equivalence** `[GATE_LEVEL_EQUIVALENT]` (`reports/gate_level.md`). Before each of these seven
proofs the structural clock check found no offender. All proofs ran concurrently:

| Proof | Pairs | Proven | Unproven | Seconds |
|---|---|---|---|---|
| `cycle_auth_gate` | 11,089 | 11,089 | 0 | 832 |
| `vcad_hw_telemetry` | 11,447 | 11,447 | 0 | 965 |
| `verif_native_tile` | 2,294 | 2,294 | 0 | 558 |
| `cycle_auth_gate/sha256_core` | 2,638 | 2,638 | 0 | 571 |
| `vcad_hw_telemetry/sha256_core` | 2,638 | 2,638 | 0 | 622 |
| `verif_native_tile/fp32_add` | 408 | 408 | 0 | 12 |
| `verif_native_tile/fp32_from_int` | 34 | 34 | 0 | 2 |

| Planted edit of `cycle_auth_gate` | Verdict | Evidence | Seconds |
|---|---|---|---|
| `tamper_path_gate` | rejected | 2 unproven of 11,164 pairs (`u_core.tamper_n_q`, `u_core.tamper_q`) | 596 |
| `trigger_trojan` | rejected | 1 unproven of 11,164 pairs (`tamper_fused`) | 358 |
| `sha256_round_gate` | rejected | 7 unproven of 2,638 pairs (`a_n`, `e_n`, `h_fin`, `t1`, `t1_a`, `t1_b`, `t1_c`) | 68 |
| `tamper_latch_clock` | rejected | structural clock check, before any SAT proof: `cycle_auth_gate._40731_: $_DFFE_PN0P_ clocked by floor_we, not clk` | 0 |

**Overhead** `[VERIFIED_IN_TOOL]` (generic gates; absolute area and timing `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]`)

| Block | Cells | Gates | Flip-flops | Transistors | Logic depth |
|---|---|---|---|---|---|
| `cycle_auth_gate` | 36,280 | 31,567 | 4,713 | 112,084 | 149 |
| `vcad_hw_telemetry` | 36,761 | 31,500 | 5,261 | 114,078 | 104 |
| `guaranteeable_mem_ctrl` | 12,465 | 9,981 | 2,484 | 38,484 | 42 |
| `conf_net_logger` | 23,740 | 20,667 | 3,073 | 73,574 | 104 |
| `act_telemetry` | 28,920 | 24,880 | 4,040 | 88,984 | 104 |
| `act_tile` | 17,573 | 15,922 | 1,651 | 60,192 | 68 |
| `verif_native_tile` | 22,387 | 21,478 | 909 | 79,528 | 718 |

Governance total (`cycle_auth_gate`, `vcad_hw_telemetry`, `guaranteeable_mem_ctrl`, `conf_net_logger`, `act_telemetry`): 138,166 cells, 427,204 transistors, 19,571 flip-flops; against `act_tile` 7.86x its cells, 7.10x its transistors; against `verif_native_tile` 6.17x its cells, 5.37x its transistors.

**Power calibration** `[CALIBRATED_SIMULATION_ONLY]` (`reports/power_calibration.md`): 100 windows, train seeds
1–10, held-out seeds 101–110; iteration 3 selected by cross-validation on the training seeds;
accepted (the acceptance bound is a held-out median of at most 5 %).

| Model | Train median | Train max | CV median | Held-out median | Held-out max |
|---|---|---|---|---|---|
| 0 nameplate | 26.95 % | 333.53 % | – | 27.01 % | 333.32 % |
| 1 utilisation | 3.33 % | 11.34 % | 3.66 % | 2.92 % | 12.13 % |
| 2 events | 1.62 % | 9.65 % | 1.77 % | 1.43 % | 11.47 % |
| **3 clock gating and stalls (selected)** | 0.47 % | 2.68 % | 0.49 % | 0.36 % | 1.82 % |
| 4 full | 0.48 % | 2.67 % | 0.52 % | 0.41 % | 1.84 % |

Residual-detector tolerance: 6 % (from the training errors). Hidden training, an
unmetered CAPABILITIES_RND netlist on the same rail:

| Scenario | Metered tile | Seed | Residual | Flagged |
|---|---|---|---|---|
| disguised | EXTERNAL_INFERENCE | 302 | +108.3 % | yes |
| fake-idle | WHOLE_CHIP_IDLE | 302 | +486.7 % | yes |

**Zero-knowledge proofs** `[PROTOTYPE_CRYPTO_REQUIRES_AUDIT]` (`reports/zk_vcad_bench.md`, release build, median of 5)

| Statement | Items | Slack bits | Proof bytes | Prove | Verify |
|---|---|---|---|---|---|
| quota | 12 | 64 | 24,864 | 143.9 ms | 83.9 ms |
| lag | 24 | 40 | 126,720 | 861.4 ms | 447.9 ms |

### 9.10 The final run

The dossier was completed with the figures of §9.9. Then `scripts/verify_all.sh` ran once more, from scratch, with
the command of §9.9, as the last action: nothing in the repository was edited after it was launched. This section
was written before that run, so its outcome is not stated here. It is recorded in `reports/verify_all.log`,
`reports/gate{1,2}.{md,json}`, `reports/gate_level.{md,json}`, `reports/power_calibration.{md,json}`,
`reports/zk_vcad_bench.{md,json}` and `reports/pytest-junit.xml`. The §9.9 records are archived in
`reports/postfix/`, so the two runs can be compared. Timings differ between runs; check counts, proof results,
proof sizes and calibration figures should not.

**Publication.** In the published copy of this repository, the reference host's Windows user name is replaced by
`USER` wherever it appears in an absolute path: `C:\Users\USER\…`, `C:/Users/USER/…`, the escaped
`C:\\Users\\USER\\…` of JSON and KiCad files, `/mnt/c/Users/USER/…` and the WSL home `/home/USER/…`. The
replacement covers every file and every earlier commit, so the published commit IDs differ from the original
ones. Nothing else differs. The changed paths are in documents, in generated reports and logs, and in the
`(source …)` field of the three KiCad netlists, which the KiCad check ignores (it compares connectivity).

### 9.11 Status matrix — Extensions E–I

The tags are those of §6 and §9. Nothing here is tapeout-ready or physically verified.

| Artifact | Tag | Evidence and scope |
|---|---|---|
| Block contracts and system theorems: `specs/gov_contracts.json`, `formal/contracts` (Lean), `hwgov.contracts.smt`, `rtl/integration/gov_compose_top.sv` | `[FORMALLY_PROVED_COMPOSABLE]` | Lean 20 root theorems (standard axioms only), SMT 21/21, `gov_compose` prove + cover; the gate's port contract is asserted of the real core (§9.3). The Lean / SMT MMIO non-interference is one-step and holds by construction of the model; GATE.Gd's Lean / SMT evidence is its quota clause |
| `rtl/flexheg/guaranteeable_mem_ctrl.sv`, `rtl/interconnect/conf_net_logger.sv` | `[VERIFIED_IN_TOOL]` | SBY prove + cover, co-simulation, composed in `gov_compose` |
| `rtl/flexheg/cycle_lease_core.sv` fault hardening (complement shadows, tamper latch pair) | `[VERIFIED_IN_TOOL]` (RTL fault model) | GATE.Gfault proved; 264-bit single-flip campaign; registers without a shadow analysed in THREAT_MODEL §8.7. Laser, EM and voltage glitching of silicon: `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` |
| `rtl/compute/act_tile.sv`, `act_telemetry.sv`, `act_node.sv`; `tools/gatesim`; `hwgov.power` | `[CALIBRATED_SIMULATION_ONLY]` | counter model fitted to gate-level switching energy of generic gates with `specs/power_model.json` energies; held-out seeds; residual and class-signature detectors. A silicon calibration: `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` |
| `rtl/compute/verif_native_tile.sv`, `fp32_add.sv`, `fp32_from_int.sv` | `[VERIFIED_IN_TOOL]` | SBY prove + cover, randomized lockstep, DiFR tests |
| `hwgov.treaty.ccc_agnostic`, hardware-R&D classification in `hwgov.vcad` | `[VERIFIED_IN_TOOL]` | checklist #25 and #26 |
| Netlists of `cycle_auth_gate`, `vcad_hw_telemetry`, `verif_native_tile` and their arithmetic leaves | `[GATE_LEVEL_EQUIVALENT]` | Yosys `equiv_*` proofs after the structural clock check; the start co-simulated from reset. Generic gates: no PDK, `[UNAVAILABLE_IN_ENV]`; steps after this netlist (placement, scan, ECOs, mask): `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` |
| Overhead figures (`hwgov.eda.overhead`) | `[VERIFIED_IN_TOOL]` (generic gates) | three of the seven netlists are the equivalence-proven ones; absolute area and timing `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` |
| `tools/zk_vcad` and its Python bridge | `[PROTOTYPE_CRYPTO_REQUIRES_AUDIT]` | real Pedersen / Schnorr / CDS proofs over Ristretto255; 21 Rust and 7 Python tests; exact proof sizes. Hiding is computational (DRBG blindings) |
| Fault injection (#22) | `[VERIFIED_IN_TOOL]` (RTL glitch model) | CXXRTL register overwrites between edges, glitched resets, extra clock edges |
| Side channels (#29) | `[VERIFIED_IN_TOOL]` (source and assembly structure); timing `[CALIBRATED_SIMULATION_ONLY]` | dudect-style bounds on this host; the zk prover is checked at source level only; power and EM analysis `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` |
| Multi-cluster drill (#30) | `[VERIFIED_IN_TOOL]` (simulation) | three RTL gates under their firmware, act tiles behind them, simulated rails |
| EQY, OpenROAD / OpenLane / Magic / Netgen / KLayout, PDKs, Boolector / Bitwuzla, Coq | `[UNAVAILABLE_IN_ENV]` | §9.2 |
