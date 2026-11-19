# VERIFICATION_REPORT

> Every number in this file was **observed** from a tool run in this repository's session. Nothing
> is extrapolated. Results recorded during development are labelled *interim*; they are superseded
> by the Gate 1/2/3 runs (§3–§5), which are re-executed from scratch on the final sources.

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
| **Not available** | Verilator, Icarus Verilog, native Yosys/SBY/ABC, Vivado/FPGA board, Linux `tc`/eBPF toolchain (WSL Ubuntu unresponsive) | see substitutions in `ARCHITECTURE.md` §1 |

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
Not covered by Gate 1 (tools absent on this host): Verilator lint, clang/BPF compilation of
`netgw/pod_limiter.bpf.c` (`[UNEXECUTED_OFFLINE]`), Linux `tc`.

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