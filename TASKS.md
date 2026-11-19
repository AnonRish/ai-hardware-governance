# TASKS — milestone tracker

Status legend: `[ ]` pending · `[~]` in progress · `[x]` done and verified in-tool · `[!]` blocked by an
external tool/environment limit (logged in `VERIFICATION_REPORT.md`).

## Phase 0 — Inspection & planning
- [x] Read all four source PDFs (`docs/`), map the exact specifications (see `ARCHITECTURE.md` §0, §4–§7)
- [x] Inventory tooling; record gaps (Verilator, Icarus, native Yosys/SBY/SMT absent; WSL unresponsive)
- [x] User-approved pinned installs into `.venv` (pyslang, YoWASP Yosys/SBY, z3-solver) and crates.io deps
- [x] Prove the simulation chain (Yosys → CXXRTL → MSVC DLL → Python ctypes) on a probe design
- [x] Write `ARCHITECTURE.md` and this `TASKS.md`

## Phase 1 — Infrastructure
- [x] `pyproject.toml` (ruff, mypy --strict, pytest), `.gitignore`, `LICENSE` (Apache-2.0), `README.md`
- [x] `tools/z3shim` (libz3 SMT-LIB2 REPL adapter) installed as `z3` console script; SBY smoke proof PASS
- [x] `hwgov.sim` CXXRTL build/ctypes harness (MSVC on Windows, g++/clang++ elsewhere), cached builds
- [x] `tools/verify.py` -> `hwgov.gates` gate runner writing `reports/gate{1,2}.{json,md}` + logs; full Gate 1 13/13 PASS (Phase 6)
- [x] slang strict-lint driver (`hwgov.eda.lint`) + Yosys synth/check flows (`hwgov.eda.synth`) + SBY runner

## Phase 2 — Module 1: AWIC / HWIC / auditor
- [x] RTL `sha256_core`, `sha256_stream` + NIST/FIPS vector co-sim (all padding boundaries 1..199 B)
- [x] RTL `hmac_sha256` + RFC 4231 vector co-sim (+ tag hidden until done)
- [x] Python golden fixed-point model + deterministic toy weights + weight image/digest
- [x] RTL `awic_wmem`, `awic_weight_auth` (LOAD→HASH→COMPARE→READY | WIPE→LOCKED)
- [x] RTL `awic_batch_gate` (HMAC ticket + anti-replay counter)
- [x] RTL `awic_matvec`, `awic_attention`, `awic_core`, `awic_top` (fixed opcodes, DFT policy)
- [x] RTL co-sim: AWIC == golden model on 20 prompts; bit-flip ⇒ wipe+LOCKED; bad ticket ⇒ stall (22 tests)
- [x] HWIC generator (`hwgov.msic`) + generated RTL + co-sim + determinism check (15 tests)
- [x] GEMM-laundering auditor (`hwgov.audit`) + 5 vulnerable fixtures + schema-validated JSON reports (11 tests)
- [x] Residual-capacity estimator + CPU-TEE classifier model + shared wire formats (17 tests)
- [x] SBY: weight-lock FSM, batch gate, core zero-exposure, top invariants — k-induction PASS observed
      (must be re-run at Gate 2: `awic_top` changed afterwards — `awic_load_pkg` split)

## Phase 3 — Module 2: FlexHEG
- [x] RTL `flexheg_zeroize_fsm`, `monotonic_counter`: slang 0/0, Yosys 0 warnings, SBY prove+cover PASS,
      16 co-sim tests pass (BOOT state added to remove a non-constant async-reset value)
- [x] Rust `flexheg-fw` (no_std core): wire, crypto, quorum, hsm, puf, counter, license, heartbeat, tamper,
      ticket, log, state — 17 unit tests pass; clippy (pedantic) `-D warnings` exit 0; rustfmt clean;
      `--no-default-features` (no_std) build ok; all 26 locked crates published before 2026-11-04
- [x] `flexheg-sim` binary + Python harness (Python-signed messages, Rust verification): 24 tests pass,
      incl. end-to-end classifier -> firmware ticket -> AWIC RTL
- [x] OpenSCAD: dual-chamber enclosure, Faraday pod rack, dual-mode bandwidth switch — `--hardwarnings`
      renders rc=0, 0 warnings; independent STL check: closed, oriented, expected body count (a floating
      detent post was found and fixed)
- [x] KiCad 10: compliance-bus opto-isolation, galvanic power guard, tamper-mesh monitor — `kicad-cli sch erc
      --severity-all`: 0 violations; exported netlists match the intended connectivity exactly (10/12/11 nets)

## Phase 4 — Module 3: datacenter boundary
- [x] Router + X25519/HKDF/AES-GCM sealed payloads (cluster + recomputation enclave only) + hash-chained
      network tap + commit-reveal beacon sampling — 13 tests pass (incl. adversarial #4: altering and
      model-swapping clusters caught deterministically; router never holds plaintext)
- [x] Bottlenecked single-layer distributed inference harness: surrogate (bypass), oracle-abuse
      (fabricated activations) and unreported inference all detected (in the 13 above)
- [x] Secure recomputation verifier: exact + bounded-tolerance modes, digest-only signed verdicts
- [x] RTL `pod_rate_limiter` (fail-closed config, clamped/frozen rates, token buckets, authenticated window
      with min spacing that reset cannot re-arm, unidirectional mode, sticky alarms): slang 0/0, Yosys generic
      + xilinx 0 warnings, SBY prove PASS (k-induction, production parameters, 383 s) + cover PASS (8/8);
      bit-exact Python twin; 9 co-sim tests incl. 25k-cycle randomized lockstep and DiLoCo / CocktailSGD /
      saturating profiles (adversarial #7)
- [x] Gateway: `netgw/tb_core.h` Q32.32 policer — MSVC `/std:c11 /W4 /WX` clean, 29/29 native checks,
      layouts by `_Static_assert`; ctypes cross-check vs independent Python policer (5 configs x 20k packets);
      `tc` (HTB + u32 police) and bpftool map generators — 12 tests. `pod_limiter.bpf.c` is
      [UNEXECUTED_OFFLINE] (no clang / kernel / tc on this host)
- [x] Bandwidth calculator reproducing MIRI pp. 123–129 (85/17 KB/s, 278 KB, 12.5 / 1,250 tok/s exact;
      812 GB / 131 GB/s / 13.1 MB/s within 1 % — MIRI's 812 GB implies ~406e9 params) — 6 tests
- [x] ≤ 1 MB/s transparency exporter + public ledger (signature, chain, sequence, rate replay) — 5 tests
- [x] Telemetry (synthetic model only): baseline signatures with split-conformal thresholds, synchrony /
      periodicity / synchronous-start detectors, power + FLOP reconciliation — 15 tests (adversarial #8:
      20/35/50 % throttling by idle insertion or clock capping, jitter, desynchronised groups all flagged;
      staggered start shown to evade the ramp detector, as MIRI warns, but not the signature)
## Phase 5 — Module 4: location, fab, ledger, split-run defences
- [x] Latency-based location attestation (`hwgov.location`): sound speed-of-light bounds (vacuum c),
      triangle-inequality acceptance, LOC1 signature/nonce/anchor/counter checks, relay indicator —
      5 tests incl. 300-trial randomized soundness (0 distant devices accepted) and an end-to-end run
      against the Rust firmware's `LOCATE` responder
- [x] Fab (`hwgov.fab`): signed wafer-record schema (JSON Schema), line reconciliation (gaps, rejects not
      destroyed, unregistered good dies, pulse budget, forged counts, unaccounted dies, unlicensed die type),
      sampling: Pois(3) = 0.9502, exact 0.9504, 1,197 samples for 95 %, Monte-Carlo 0.950 — 4 tests
- [x] Compute ledger (`hwgov.ledger`): rho_F 6.3, rho_E 11, rho_B 12, F_E(0) 6.38M ("6.4M"),
      F_B(0) 175.5M ("180M"), alpha F = 1.6M / 44M, all HP ledger percentages, census K_M(US) 12k,
      phi = 1e-4 -> 310k (0.18 %, ~2.2 OOM headroom), durability 10.2 y at 57 %/yr, interval ledgers,
      recomputation accounting (1.5x cap) — 7 tests. NOT reproduced exactly: HP's mid-2027 F_E "14M"
      computes to 13.4M (documented)
- [x] Certified init / data order / Proof-of-Training-Transcript (`hwgov.training_proofs`) — 9 tests
      (adversarial #9: split run continuing weights, split run continuing data order, spliced weights)
- [x] Multi-GPU TEE chain (`hwgov.tee_chain`), cryptographic escrow (`hwgov.escrow`), PoW validator
      (`hwgov.pow`) — 4 tests
## Phase 6 — Gate 1 (0 errors / 0 warnings)
- [x] Gate 1 run on the pre-Gate-3 code: 13/13 PASS (`reports/gate1.json`, 2026-11-18T23:33:31Z) after fixing
      a runner bug (lint child env) and 2 slang warnings in audit fixtures (history in VERIFICATION_REPORT §3)
- [x] slang strict lint of every RTL top (22) · Yosys synth/check/no-latch (17) · synth_xilinx (3)
- [x] ruff check + format check · mypy --strict (82 files)
- [x] cargo build (std + no_std) · clippy -D warnings · fmt --check
- [x] MSVC /W4 /WX (gateway C core) · OpenSCAD --hardwarnings renders (3) · kicad-cli ERC (3)
- [x] Re-run after the Gate 3 fixes: 13/13 PASS (`reports/gate1.json`, 2026-11-18T23:53:05Z)

## Phase 7 — Gate 2 (simulation, formal, adversarial negatives 1–9)
- [x] Gate 2 run on the pre-Gate-3 code: 17/17 PASS (`reports/pre_gate3/gate2.json`, 2026-11-18T23:40:31Z) —
      pytest 218 passed / 0 failed / 0 skipped; cargo test 17; native C 29/29; all 13 SBY tasks PASS
      (incl. the required `awic_top` re-proof after the `awic_load_pkg` split)
- [x] Adversarial checklist 1–9 each mapped to passing tests (and proofs where applicable): 9/9
      (table in `VERIFICATION_REPORT.md` §4)
- [x] Re-run after the Gate 3 fixes: 17/17 PASS (`reports/gate2.json`, 2026-11-19T00:00:25Z) — pytest 228
      passed / 0 failed; cargo test 17; native C 29/29; 13/13 SBY tasks PASS; adversarial 9/9

## Phase 8 — Gate 3 (red team + dossier)
- [x] Re-read of the security-relevant sources + pattern sweep + ARCHITECTURE-vs-code comparison;
      `reports/redteam_findings.md`: 17 findings (1 high in the protocol model, 4 medium, 6 low, 6 info)
- [x] Fixes with regression tests for 13 findings (2 documentation-only), 1 partly fixed, 3 documented as
      residual risk; affected suites observed passing (62 + 29 Python tests, cargo test 17)
- [x] Re-run Gates 1–2 on the fixed code and record them (`VERIFICATION_REPORT.md` §5): 13/13 and 17/17 PASS
- [x] `THREAT_MODEL_AND_ASSUMPTIONS.md` (adversary, MIRI caveats with page references, component
      assumptions, residual risks), `FOUNDRY_AND_LAB_HANDOFF.md`
- [x] `VERIFICATION_REPORT.md` (§1–§6 from observed results, incl. status matrix), `EXECUTIVE_BRIEF.md`