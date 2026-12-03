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

---

# Extensions A–D (FLI Draft Articles, MIRI26, Pacing AI / VCAD) — started 2026-11-19

## Phase 9 — Phase 0 for the extensions: inspection, live sources, reconciliation
- [x] Re-inspect toolchain (`which verilator iverilog yosys sby z3 boolector bitwuzla cargo pytest mypy ruff
      kicad-cli openscad playwright`) on Windows and WSL; record in ARCHITECTURE §1
- [x] Baseline Modules 1–4 before any change: pytest **227 passed / 1 failed** in a fresh Windows worktree —
      the failure (`test_hwic.py::test_generation_is_deterministic_and_committed`) was CRLF conversion of the
      committed LF generated RTL (`core.autocrlf=true`, no `.gitattributes`); fixed with `.gitattributes`
      (`* text=auto eol=lf`) and a lossless re-normalisation → 228/228; `cargo test` 17/17
- [x] Fixed a pre-existing hygiene bug: the KiCad check overwrote the committed `.net` snapshots (absolute path +
      timestamp churn) on every run; the snapshot is now refreshed only when connectivity changes
- [x] Read FLI (Annexes A, B.1, B.2, C.1, C.2 + commentary; Art. 3–8, 10, 13, 16); MIRI26 is **not** in `docs/`
      (`bill.pdf` is a different document) — read arXiv:2511.10783v3 HTML instead
- [x] Fetch PAI (all supplements and appendices are server-rendered) and AIF; record URL, UTC time, HTTP status,
      bytes, SHA-256 in `docs/fetched/README.md`; structured extractions (no verbatim copies) in `docs/fetched/`;
      Supplement B measure × attack matrix extracted from the figure's SVG data attributes (40 cells + 2 "all")
- [x] Log unresolvable items under `[REQUIRES_SOURCE_INSPECTION]` (CoT-informativeness definition, client-side
      JS views, MIRI26 page numbers, a summariser claim about a second model run that is not in the page text)
- [x] ARCHITECTURE §9–§15: Mode Reconciliation Matrix, cross-layer schema, demarcation boundary, Extensions A–D

## Phase 10 — Cross-layer schema and golden vectors
- [x] `specs/protocol_schema.json` (ACL1, ACG1, SUS1, RCP1 + enums + HKDF labels)
- [x] `hwgov.annexc.schema` (schema-driven codecs) + `hwgov.annexc.golden` (deterministic vectors, `.json` + `.txt`)
- [x] Consistency tests: Python ↔ schema, Rust ↔ `protocol_layout.txt`, RTL packages ↔ schema (schema +
      protocol tests 12 passed; Rust `golden_vectors` tests passed; golden ACG1 messages verify in silicon)

## Phase 11 — Extension A: RTL
- [x] `cycle_auth_pkg`, `acg1_pkg`, `rcp1_pkg`, `auth_replay_window`, `acg1_receiver`, `cycle_lease_core`,
      `cycle_auth_gate`, `vcad_meter`, `vcad_hw_telemetry`, `cycle_guard_top`, `awic_leased_top` — slang 0/0
      (Yosys generic / xc7: recorded in the Gate 1 run, `VERIFICATION_REPORT.md` §7)
- [x] SBY `cycle_lease_core` prove (k-induction, 36 s) + cover: properties (a)–(d) + 10 non-vacuous covers
- [x] SBY `vcad_meter` prove (k-induction at 64-bit width, ~5 min) + cover: property (e), monotonic / no-wrap
      meters and the partition theorem Σ active + idle ≤ total (the first two formulations timed out; the
      direct 9-term sum is carried by formal-only running partial sums — ARCHITECTURE §9.6)
- [x] Python bit-exact twin (`hwgov.annexc.gate_model`) + CXXRTL co-sim incl. randomized lockstep (18 passed)

## Phase 12 — Extension A: firmware + end-to-end
- [x] Rust `lease`, `replay`, `receipt`, `flops` (u128) modules + `EnforcementMode` + simulator commands;
      clippy -D warnings, fmt (cargo test 30 passed in development; final counts in the Gate 2 run)
- [x] Python harness tests for all three modes (16 passed; legacy tests #1–#9 unchanged)
- [x] End-to-end: Python-signed ACL1 → Rust firmware → ACG1 → CXXRTL `cycle_guard_top` / `awic_leased_top`
      → RCP1 receipt → firmware countersignature → Python verification (3 passed). Found and fixed on the way:
      two test-harness bugs (golden model recomputed every cycle; batch ticket not held until `tk_ready`) and
      a simulator modelling gap (CXXRTL lost the derived `gclk` edges → `derived_clock_levels`)

## Phase 13 — Extension B
- [x] CCC/TPP classifier + admission controller; `op_limits_gate` RTL + twin + SBY (prove, prove_rate,
      cover) + lockstep co-sim; power-off policy + quorum resume orders; `link_latency_floor` (VII.4(a)
      latency) RTL + twin + SBY prove/cover + lockstep co-sim
- [x] Annex B.2 digital perimeter, auditor-managed log, canary channel, ZDR gate, deployment-lag gate

## Phase 14 — Extension C
- [x] Registry (120/90-day, staged consolidation, 14-day transfers, destruction certificates, 700 W screening)
- [x] FLOP tiers (exact ints) + AI Technique Whitelist AST/config verifier
- [x] Authorization server (certificate, suspensions, tax, VCAD gate for capabilities-capable leases only,
      IV.2 approvals + whitelist, exact pooled quota, authority-chosen lag checkpoint)

## Phase 15 — Extension D
- [x] VCAD accounting DB, H100e aggregation (PAI appendix example exact: 595,941,600 H100e-h, 64/2/19/4/4/7 %),
      reconciliation, scoping
- [x] Supplement C classifier; biweekly disclosures + 5 tier validators (tier 5: receipts + ZK ledger);
      beacon-seeded compute-weighted N-project sampling
- [x] Two-tier auditing engine (attacks 1–8, measures 1–17, Scenario 1/2 tables exact)
- [x] Pacing / overhang / Cobb-Douglas / deployment-lag simulator incl. conditional (safety-case) caps

## Phase 16 — Gates, red team, dossier
- [x] Gate runner: new tops, formal jobs, adversarial items 10–24 (176 test references across items 1–24,
      all resolving); `scripts/verify_all.sh`
- [x] Independent fresh-context red-team audit of Extensions A–D (Gate 3): 18 findings, two critical —
      `reports/redteam_extensions_findings.md`
- [x] Fix every finding, each with regression tests (finding 1 first reproduced against the unfixed RTL: a
      zero-tag ACG1 forgery accepted on a stale MAC completion in CXXRTL, and a BMC counterexample):
  - [x] receiver MAC freshness + `formal/acg1_receiver.sby` (prove + cover)
  - [x] persisted anti-replay / suspension / ruleset state (`nvstore`, write-ahead), schema v2 (`ACL1.not_after`,
        `SUS1.min_authorization_id`), gate floor interlock, cross-reset non-replay proof
  - [x] per-chip lease rate + validity, registry device IDs, suspension revocation floor (stockpiling, chip
        binding, pool pumping)
  - [x] tier-5 anchors (every chip, opening receipts, ratios), pre-beacon population commitment, verifier
        scenario, ZK opening ranges
  - [x] always-on tamper and power-off latches (`aon_rst_n`), `power_enable` only when configured, resume
        orders bound to facility and age
  - [x] fail-closed whitelist allowlist, CCC aggregate per component, exact-set admission, thresholds as
        parameters, duplicate authority keys refused, enum range checks, stray files removed, doc fixes
- [x] Gate 1 and Gate 2 from scratch after the final edit (`scripts/verify_all.sh`, 2026-11-20, 2 h 20 min,
      exit 0): Gate 1 13/13 (0 errors, 0 warnings), Gate 2 28/28 (pytest 483 passed, cargo test 33, native
      C 29, 24 SBY tasks PASS, adversarial 24/24); Verilator / Icarus `[UNEXECUTED_OFFLINE]`
- [x] Update ARCHITECTURE, THREAT_MODEL_AND_ASSUMPTIONS, FOUNDRY_AND_LAB_HANDOFF for the fixes
- [x] VERIFICATION_REPORT §8 and EXECUTIVE_BRIEF with the final run's numbers

## Phase 17 — Lint+ with Verilator and Icarus (2026-11-25)
- [x] Install Verilator 5.032 and Icarus Verilog 12.0 in WSL Ubuntu (user-approved)
- [x] Fix the Lint+ step of `verify_all.sh`: drop the invalid `-Werror`, pass `--top-module` as two arguments,
      lint the same 30 tops as slang by index (so `AWIC_DFT_BUILD` is included), fail on any output
      (`verilator --quiet`; Icarus "sorry" notes exit 0), keep per-top logs
- [x] Fix every finding without changing behaviour: unused bits (`sha256_stream`, `awic_batch_gate`,
      `awic_attention`), synchronous and asynchronous use of one reset (`monotonic_counter`), index width
      (`link_latency_floor`), an Icarus elaboration error and sensitivity notes (`awic_attention`,
      `sha256_core`, `sha256_stream`, `awic_batch_gate`, `cycle_lease_core`), and the audit fixtures
- [x] Regenerate `reports/audit_*.json` (new netlist statistics; the committed files also predated the
      current auditor's finding wording)
- [x] `scripts/verify_all.sh` from scratch after the last edit, with `HWGOV_REQUIRE_VERILATOR=1`
      (2026-11-25, 1 h 52 min, exit 0): Gate 1 13/13, Lint+ 60/60 runs with no output, Gate 2 28/28
      (pytest 483 passed, cargo test 33, native C 29, 24 SBY tasks PASS, adversarial 24/24)
- [x] VERIFICATION_REPORT §8.1–§8.4 and EXECUTIVE_BRIEF with that run's numbers

---

# Extensions E–I (compositional contracts, power calibration, verification-native tile, gate-level and ZK evidence, fault / side-channel drills) — started 2026-11-25

**Checkpoint rule.** `scripts/verify_all.sh` runs from scratch after each extension, in the order E → F → G → H → I,
and must exit 0 before work on the next extension starts. Modules 1–4, Extensions A–D and their checklist items
stay green throughout; no assertion is relaxed and no threshold lowered.

**Checklist numbering.** The user's items #21–#30 are this phase's tests. The four supplementary items the
previous phase added as 21–24 (Supplement D attack 8, MIRI26 VII.3/VII.4, cross-layer golden vectors, tier-5
receipts + ZK ledger) keep their content and test mapping and are renumbered 31–34.

## Phase 18 — Phase 0 for E–I: baseline, open-gap inventory, toolchain
- [x] Base the branch on `claude/hw-verification-repo-unify-05601e` @ 8193de4 (Modules 1–4 + Extensions A–D,
      fast-forward); re-normalise 153 working-tree files that the first checkout had left with CRLF (index
      unchanged, `git diff` empty)
- [x] Baseline `scripts/verify_all.sh` from scratch with `HWGOV_REQUIRE_VERILATOR=1` (2026-11-25T19:57:48Z →
      2026-11-26T00:04:47Z, exit 0): Gate 1 13/13, Lint+ 60/60 clean runs, Gate 2 28/28 (pytest 483 passed, cargo
      test 33, native C 29, 24 SBY tasks PASS, adversarial 24/24). Artifacts: `reports/baseline_phase0/`
- [x] Open-gap inventory of every `[UNEXECUTED_OFFLINE]`, `[SYNTAX_CHECKED_ONLY]`, `[DRAFT_REQUIRES_EE_ME_REVIEW]`,
      `[REQUIRES_SOURCE_INSPECTION]` and `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` item (VERIFICATION_REPORT §9.1)
- [x] Toolchain probe on Windows and WSL (lean, lake, coqc, z3, boolector, bitwuzla, yosys, eqy, sby, verilator,
      iverilog, openroad, openlane, magic, netgen, klayout, cargo, pytest, mypy, ruff), offline Cargo cache and
      PDK search (VERIFICATION_REPORT §9.2)
- [x] Feasibility probes in a scratch directory: Lean 4.33.1 offline (`omega`, `bv_decide`, `decide`); Yosys
      `equiv_make` / `equiv_simple` / `equiv_induct` of `cycle_lease_core` against its CMOS-mapped netlist (1,496 of
      1,496 `$equiv` cells proven) and a one-gate Trojan on `tamper_fused` left unproven; CXXRTL VCD C API present

## Phase 19 — Extension E: compositional formal contract layer  (checkpoint E)
- [x] `guaranteeable_mem_ctrl` (RTL, twin, SBY prove + cover) and `conf_net_logger` (RTL, twin, SBY prove +
      cover); `gov_compose_top` with an untrusted MMIO host, raw issue port, clock enables, warm / partial resets
- [x] Fault-shadow hardening of `cycle_lease_core` (complement registers for state / remaining cycles / quota,
      `compute_en` also needs `rem != 0`); every existing lease-core property re-proved
- [x] Lean 4 specification `formal/contracts/GovContracts.lean`: block contracts, C1–C3, MMIO non-interference,
      cover witness; axiom audit of every root theorem
- [x] Bit-precise SMT-LIB2 contract checks (`formal/contracts/smt/`, z3) incl. non-interference and a BMC cover
- [x] Composed SBY proof `formal/gov_compose.sby` by assume-guarantee composition: the gate's port contract
      (`formal/contracts/gate_port_contract.svh`) asserted of the real core in `cycle_lease_core.sby`, assumed by
      the gate abstraction, transferred by straight wiring (netlist check); block assumptions asserted, i.e.
      discharged; covers in the same model; key isolation `cycle_auth_gate.sby`; contract mutants refuted
- [x] Contract registry `specs/gov_contracts.json` + consistency tests; structural MMIO-isolation check
- [x] CXXRTL suites (memory controller, logger, composed boundary); checklist item #21
- [x] Checkpoint: `verify_all.sh` from scratch, exit 0 (2026-11-26T02:38:48Z → 04:56:24Z: Gate 1 13/13, Lint+ 66/66
      clean runs on 33 tops, Gate 2 38/38 — pytest 539 passed, 32 SBY tasks PASS, adversarial 25/25 items;
      `reports/checkpoint_e/`)

## Phase 20 — Extension F: RTL-counter-to-power calibration and covert-training detection  (checkpoint F)
- [x] Compute tile `act_tile` with attested activity counters (`total_cycles`, `active_cycles`,
      `whole_chip_idle_cycles`, `sram_reads`, `sram_writes`, `interconnect_flits`, `mac_ops`, `stall_cycles`)
      and a clock gate on exactly the idle-credited cycles; ACT1 receipts (`act_telemetry`, schema, golden);
      counter contract proved (`formal/act_tile.sby`)
- [x] Gate-level switching activity: generic-CMOS netlist → `tools/gatesim` (Rust; checked net for net against
      CXXRTL of the same netlist and cycle for cycle against the RTL) → VCD → SAIF (Rust and Python, byte-
      identical) → switched-capacitance energy (`specs/power_model.json`) for the five workload profiles and the
      disguised-training scenarios
- [x] `hwgov.power.calibrator`: interpretable counter-only exact NNLS, strictly disjoint train / held-out seeds,
      pre-registered iteration schedule with cross-validated selection, held-out median error <= 5 %
      (`reports/power_calibration.md`); VCAD residual and class-signature detectors (`hwgov.vcad.auditing`)
- [x] Checklist item #23; checkpoint: `verify_all.sh` from scratch, exit 0 (2026-11-26, 2 h 19 min; Gate 1 16/16,
      Gate 2 42/42, pytest 570 passed, 34 SBY tasks PASS, adversarial 26/26; VERIFICATION_REPORT §9.4)

## Phase 21 — Extension G: verification-native tile, architecture-agnostic CCC, EDA-swarm classification  (checkpoint G)
- [x] `verif_native_tile`: single-owner local SRAM, fixed reduction order (bit-exact) vs nondeterministic order;
      DiFR verifier; tenant isolation via the Guaranteeable Memory handshake (formal + co-simulation)
- [x] Architecture-agnostic CCC (non-GPU ASICs, CGRA / spatial dataflow / interaction-net, mature-node arrays,
      reticle-area and power-normalised bounds); Supplement C `HW_ARCHITECTURE_RND` / `AUTONOMOUS_EDA_SWARMS`
- [x] Checklist items #24–#26; checkpoint: `verify_all.sh` from scratch, exit 0 (2026-11-27, 3 h 06 min; Gate 1
      16/16, Gate 2 44/44, pytest 604 passed, 36 SBY tasks PASS, adversarial 29/29; VERIFICATION_REPORT §9.5)

## Phase 22 — Extension H: gate-level equivalence, overhead report, zero-knowledge VCAD proofs  (checkpoint H)
- [x] Gate-level synthesis (generic CMOS cells; no PDK on this host) and RTL-vs-netlist equivalence of the
      governance blocks, compositional with both halves proven (each block around its kept arithmetic leaves,
      cut out; each leaf netlist against its RTL, operator outputs kept as cut points); base case by
      co-simulation from reset; three planted edits rejected; area / cell / transistor / logic-depth overhead
      report (`reports/gate_level.md`)
- [x] `zk_vcad` (Rust): Pedersen + Schnorr / CDS proofs over Ristretto255 for quota & completeness and
      deployment lag; benchmarks; Python bridge
- [x] Checklist items #27–#28; checkpoint: `verify_all.sh` from scratch, exit 0 (2026-11-28, second run, 8 h
      14 min; the first failed only on a cover killed while the computer slept; Gate 1 19/19, Gate 2 47/47,
      pytest 626 passed, 36 SBY tasks PASS, adversarial 31/31; VERIFICATION_REPORT §9.6)

## Phase 23 — Extension I: fault injection, side channels, multi-cluster drill  (checkpoint I)
- [x] Checklist items #22, #29, #30 (with #21, #23–#28 from E–H: ten new items): fault-injection campaign on the
      shadow-protected registers (`tests/ext_i_faults`, `CxxrtlSimulator.force`); constant-time checks and the
      dudect-style `ct-bench` (`tests/ext_i_sidechannel`, `firmware/flexheg/src/bin/ct_bench.rs`); the
      three-cluster treaty drill (`tests/ext_i_drill`); ARCHITECTURE §21, THREAT_MODEL §8.7
- [x] Checkpoint: `verify_all.sh` from scratch, exit 0 (2026-11-28, 2 h 39 min; Gate 1 19/19, Lint+ 76/76, Gate 2
      47/47, pytest 641 passed, 36 SBY tasks PASS, adversarial 34/34; VERIFICATION_REPORT §9.7)

## Phase 24 — Fresh-context adversarial audit, fixes, final run, dossier
- [x] Independent fresh-context audit of Extensions E–I: 14 findings (2 high, 5 medium, 4 low, 3 informational),
      every one fixed, with regression tests for F1–F10 and F14 (VERIFICATION_REPORT §9.8)
- [x] Post-fix `verify_all.sh` from scratch, exit 0 (2026-12-03, 1 h 52 min; the first attempt was cut off by
      standby and is not counted; Gate 1 19/19, Lint+ 78/78, Gate 2 47/47, pytest 663 passed, 36 SBY tasks
      PASS, adversarial 34/34; VERIFICATION_REPORT §9.9)
- [x] Refresh ARCHITECTURE, THREAT_MODEL, VERIFICATION_REPORT, EXECUTIVE_BRIEF, FOUNDRY_AND_LAB_HANDOFF with the
      post-fix run's figures
- [~] Final `verify_all.sh` from scratch, launched as the last action, with no edit of any file afterwards. This
      list was written before it, so it cannot record the outcome: that run's own `reports/` output is its
      record (VERIFICATION_REPORT §9.10)
