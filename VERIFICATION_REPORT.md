# VERIFICATION_REPORT

> Every number in this file was **observed** from a tool run in this repository's session. Nothing
> is extrapolated. Results recorded during development are labelled *interim*; they are superseded
> by the Gate 1/2/3 runs (§3–§5 for Modules 1–4, §8 for Extensions A–D, both re-executed from scratch on
> the final sources).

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