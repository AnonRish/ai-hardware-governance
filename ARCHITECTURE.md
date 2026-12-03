# ARCHITECTURE — Reference Hardware & Verification Engineering Repository for AI Hardware Governance

> **Honesty & Verification Boundary.** Everything in this repository is a *reference design*
> exercised in software tools (lint, synthesis, cycle-accurate RTL simulation, SMT-based model
> checking, unit/property tests, CAD render/ERC). **Nothing here is tapeout-ready, nation-state
> tamper-proof, or physically validated.** Every artifact carries a status tag in
> `VERIFICATION_REPORT.md`; physical claims require the foundry/lab work in
> `FOUNDRY_AND_LAB_HANDOFF.md`.

Scope is strictly defensive: compliance verification, anti-tamper response, dataflow isolation,
cryptographic attestation and accounting. No offensive tooling, no side-channel key-extraction
tooling, no biological content. Telemetry work is limited to *classifying the monitored party's own
declared workloads* (baseline signatures + anomaly detection), as in MIRI 2024 pp. 37, 132–135.

---

## 0. Source documents (in `docs/`) and citation keys

| Key | Document |
|-----|----------|
| **HP** | *The Feasibility of a Hardwired Pause of Frontier AI Training*, Working Paper v1.0.1, Oct 2026 |
| **A27** | *AI 2027*, Apr 2025 (Appendix S, pp. 66–67) |
| **A40** | *AI 2040: Plan A — The Deal*, Jul 2026 |
| **MIRI** | *Mechanisms to Verify International Agreements About AI Development*, MIRI TGT, 27 Nov 2024 |
| **FLI** | *Draft Articles on the Safe Development and Diffusion of Artificial Intelligence*, FLI & CIGI, Web v2, 18 Jun 2026 (local PDF; printed page numbers = PDF page + 3) |
| **MIRI26** | Scher, Abecassis, Barnett, Abeyta, *An International Agreement to Prevent the Premature Creation of Artificial Superintelligence*, arXiv:2511.10783v3 (8 May 2026) — **not in `docs/`**; read from arXiv HTML, cited by Article/¶ (`docs/fetched/miri-asi-agreement-2026.md`) |
| **PAI** | Dean & Larsen, *Pacing AI via Compute Reallocation* incl. Supplements A–D (Supplement C by Westover & Sheffield) and Appendices, https://pacing-ai.com/ (fetched 2026-11-19, SHA-256 in `docs/fetched/README.md`) |
| **AIF** | Larsen & Dean, AI Futures Project linkpost, 18 Nov 2026, https://blog.aifutures.org/p/pacing-ai-via-compute-reallocation |

Page numbers below are the printed page numbers (identical to PDF page indices for A40, A27, MIRI).
`docs/bill.pdf` (a ControlAI US "ASI bill" discussion draft) is not one of the seven sources and is not used.
Fetched-source provenance (URLs, timestamps, HTTP status, byte counts, SHA-256) and every unresolved item
(`[REQUIRES_SOURCE_INSPECTION]`) are in `docs/fetched/README.md`.

---

## 1. Toolchain actually available (inspected 2026-11-15) and substitutions

| Requested tool | Status on this host | Substitute used (and why it is at least as strict where possible) |
|---|---|---|
| `verilator --lint-only -Wall` | **not installed** at inspection (WSL Ubuntu unresponsive); **Verilator 5.032 added in WSL on 2026-11-25** (update below) | Gate 1 lint: **slang** (`pyslang` 12.1.0, IEEE 1800-2017 compliant elaborating compiler) with all warning groups enabled and warnings promoted to errors, plus Yosys `check -assert`, `-noautowire`, latch/multi-driver checks. Verilator now also runs in `verify_all.sh` (Lint+) |
| `iverilog` / Verilator simulation | **not installed** at inspection; **Icarus 12.0 added in WSL on 2026-11-25**, used for elaboration lint only | **Yosys CXXRTL** → C++ → **MSVC 14.44** DLL → Python `ctypes` testbenches (cycle-accurate simulation of the Yosys-elaborated RTL). There are no Icarus or Verilator testbenches |
| `yosys` | installed into `.venv` as **YoWASP Yosys 0.70** (WebAssembly build) | — (generic `synth` for ASIC-clean profile, `synth_xilinx -family xc7` for the Artix-7 FPGA profile) |
| `sby` | installed as **YoWASP SBY** | `smtbmc` engine (BMC + k-induction). ABC's PDR engine is unavailable (no `yosys-abc` binary in YoWASP) |
| SMT solver | `z3-solver` 5.3.2 wheel ships **libz3 only, no CLI** | `tools/z3shim`: a thin adapter exposing libz3's own SMT-LIB2 interpreter (`Z3_eval_smtlib2_string`) as a `z3 -smt2 -in` executable so `yosys-smtbmc` can drive it |
| `cargo`, `clippy`, `rustfmt` | installed (stable, MSVC host) | — |
| `mypy`, `ruff`, `pytest` | installed | `flake8` not installed (ruff covers the pyflakes/pycodestyle rule sets) |
| `kicad-cli` | **KiCad 10.0** installed | ERC + netlist export run for real |
| `openscad` | installed | full render to STL with `--hardwarnings` |
| `tc` / eBPF toolchain (clang, bpftool, Linux kernel) | **not available** (Windows host, WSL hung) | tc command generator unit-tested in Python; eBPF token-bucket *core* compiled and unit-tested natively with MSVC `/W4 /WX`; the kernel-attached BPF program is tagged `[UNEXECUTED_OFFLINE]` |
| Vivado / FPGA board | **not available** | Yosys `synth_xilinx` resource estimate only; no bitstream, no timing closure, no on-board test |

Pinned downloads (user-approved, all ≥ ~2 weeks old at install time): PyPI `pyslang==12.1.0`,
`yowasp-yosys==0.70.0.0.post1259`, `yowasp-runtime==1.96`, `wasmtime==47.0.1`,
`z3-solver==5.3.2.0`; crates.io RustCrypto/dalek crates pinned in `firmware/flexheg/Cargo.toml`.

**Re-inspection 2026-11-19 (Extensions A–D).** `which verilator iverilog yosys sby z3 boolector bitwuzla`
finds none of them on the Windows `PATH`; the project `.venv` (in the main checkout) provides
`yowasp-yosys`, `yowasp-sby`, `yowasp-yosys-smtbmc`, `yowasp-yosys-witness` and the `z3` shim. WSL2 is now
responsive (Ubuntu, kernel 6.18) but has **none** of Verilator, Icarus, Yosys, SBY, Z3, Boolector or
Bitwuzla installed; installing them is a download that has not been approved, so Verilator lint and
Verilator testbenches remain `[UNEXECUTED_OFFLINE]` and the substitutes above stay in force (the runner picks
Verilator up automatically if it appears on `PATH`). `cargo`/`rustc` 1.100.0, `pytest` 8.1.1, `mypy` 2.4.1,
`ruff` 0.17.5, `kicad-cli` 10.0, `openscad` 2021.01 present; Playwright absent (not needed: the fetched pages
are server-rendered). Git Bash cannot fork on this host (`0xC0000142`), so `scripts/verify_all.sh` runs under
WSL bash and drives the Windows toolchain through interop.

**Update 2026-11-25 (Lint+).** With the user's approval, `apt-get install verilator iverilog` added
**Verilator 5.032** and **Icarus Verilog 12.0** to WSL Ubuntu (neither is on the Windows `PATH`).
`scripts/verify_all.sh` runs `verilator --quiet --lint-only -Wall` and `iverilog -g2012 -Wall` on the same
30 tops as the slang lint and fails on any diagnostic. Their first run found warnings and one Icarus
elaboration error that slang had not reported; all were fixed without changing behaviour
(`VERIFICATION_REPORT.md` §8.2). Simulation remains CXXRTL.

---

## 2. Repository layout

```
ARCHITECTURE.md  TASKS.md  README.md  LICENSE
EXECUTIVE_BRIEF.md  THREAT_MODEL_AND_ASSUMPTIONS.md  VERIFICATION_REPORT.md  FOUNDRY_AND_LAB_HANDOFF.md
pyproject.toml                     Python package `hwgov` (src layout), ruff/mypy/pytest config
rtl/
  common/   sha256_core.sv  sha256_stream.sv  hmac_sha256.sv
  awic/     awic_pkg.sv  awic_weight_auth.sv  awic_batch_gate.sv  awic_matvec.sv
            awic_attention.sv  awic_core.sv  awic_wmem.sv  awic_top.sv
  hwic/     (generator output, checked in) hwic_weight_rom.sv  hwic_top.sv  hwic_cm_*.sv
  flexheg/  flexheg_zeroize_fsm.sv  monotonic_counter.sv
            cycle_auth_pkg.sv  auth_replay_window.sv  cycle_auth_gate.sv        (Extension A)
            vcad_hw_telemetry.sv  cycle_guard_top.sv                              (Extension A)
            guaranteeable_mem_ctrl.sv                                             (Extension E)
  interconnect/ pod_rate_limiter.sv  op_limits_gate.sv                           (op_limits: Extension B.2)
            conf_net_logger.sv                                                    (Extension E)
  integration/  awic_leased_top.sv  (AWIC behind the cycle-lease gate, gated datapath clock)
            gov_compose_top.sv  (the composed boundary, Extension E)
  compute/  act_tile.sv  act1_pkg.sv  act_telemetry.sv  act_node.sv               (Extension F)
            fp32_add.sv  fp32_from_int.sv  verif_native_tile.sv                   (Extension G)
  audit_fixtures/  deliberately vulnerable designs the auditor must flag
formal/     *.sby jobs + formal wrapper modules · stubs/ (abstractions) · contracts/ (Lean 4 lake project,
            generated SMT-LIB2 checks, the shared SystemVerilog contract clauses; Extension E)
specs/      protocol_schema.json (single cross-layer schema) · golden/ (Python→Rust→RTL golden vectors) ·
            vcad_policy_params.json · vcad_attacks.json · technique_whitelist.json · vcad_disclosure.schema.json ·
            gov_contracts.json (E) · power_model.json (F) · ccc_agnostic.json (G)
src/hwgov/  Python reference implementations (see §4–§7, §9–§14, §17–§19)
            annexc/ (lease protocol, gate twin, golden vectors, authorization server) · treaty/ (CCC/TPP,
            registry, FLOP tiers, whitelist, compliance, op limits, architecture-agnostic CCC) · perimeter/
            (Annex B.2 perimeter, auditor log, canaries, ZDR gate, deployment-lag gate) · vcad/ (accounting,
            Supplement C classifier, disclosures, two-tier auditing, pacing simulator) · contracts/ and
            compose/ (Extension E) · power/ (Extension F: gate level, SAIF, power model, calibrator) · verif/
            (Extension G: binary32 model, tile twin, DiFR) · eda/ (synthesis, lint, formal jobs; Extension H:
            equivalence.py, overhead.py, trojans.py) · vcad/zk_vcad.py (bridge to tools/zk_vcad, H)
tests/      pytest suites (unit, property, adversarial, RTL co-simulation); ext_a_* … ext_i_* for Extensions A–I
firmware/flexheg/   Rust crate `flexheg-fw` (no_std core + `flexheg-sim` host binary + `ct-bench` timing
            harness, Extension I)
netgw/      tc generator output samples, eBPF program + natively-tested token-bucket core
cad/openscad/  cad/kicad/
docs/fetched/  provenance + structured extraction of the live sources (PAI, AIF, MIRI26) and the FLI map
scripts/    verify_all.sh (master runner: Gate 1 + Gate 2 from scratch, fail-fast, logged)
tools/      verify.py (gate runner), z3shim/, sim build helpers · gatesim/ (Rust gate-level simulator, F) ·
            zk_vcad/ (Rust Pedersen / Sigma prover and verifier over Ristretto255, H)
reports/    machine-readable gate outputs (JSON) and raw logs
```

---

## 3. Shared cryptographic conventions

* **Hash:** SHA-256 (FIPS 180-4) everywhere a digest is hardware-checked; SHA-512 only inside Ed25519.
* **MAC:** HMAC-SHA256 (RFC 2104), 32-byte keys.
* **Signatures:** Ed25519 (RFC 8032), strict verification (`verify_strict` in Rust; `cryptography` in Python).
* **KDF:** HKDF-SHA256 (RFC 5869) with explicit `info` labels (`"flexheg/attest"`, `"flexheg/awic-mac"`, …).
* **Integers:** big-endian on the wire. **Comparisons of secrets/tags:** constant-time (`subtle::ConstantTimeEq`,
  `hmac.compare_digest`; in RTL a full-width XOR/OR-reduce with no early exit).
* **Domain separation:** every signed/MACed message begins with a 4-byte magic and is signed over
  `ascii_context || body` where the context string is listed with each message below.
* **Randomness:** OS CSPRNG (`secrets`, `os.urandom`) for nonces; deterministic HMAC-DRBG (SP 800-90A
  style, SHA-256) only where *reproducibility is the point* (certified initialization/data order).

### 3.1 Wire formats (byte-exact; implemented identically in Python `hwgov.wire`, Rust `flexheg_fw::wire`, RTL)

| Message | Magic | Body layout (big-endian) | Signed/MACed by | Context string |
|---|---|---|---|---|
| AWIC batch MAC input | `AWB1` | `magic(4) ‖ batch_ctr u32 ‖ n_tokens u8 ‖ tokens[n] (1 byte each)` | HMAC-SHA256 under AWIC session key (RTL verifies) | — (magic is the separator) |
| Classifier authorization | `CLS1` | `model_id[32] ‖ batch_ctr u32 ‖ n_tokens u8 ‖ prompt_digest[32] ‖ verdict u8 ‖ tee_measurement[32]` | Ed25519, CPU-TEE classifier key | `FLEXHEG-CLASSIFIER-v1` |
| Continue heartbeat | `HBT1` | `fleet_id[32] ‖ epoch u64 ‖ issued_at u64 ‖ valid_until u64 ‖ policy_version u32 ‖ nonce[16]` | Ed25519 × quorum (t-of-n authorities; default n-of-n) | `FLEXHEG-HEARTBEAT-v1` |
| Offline license | `LIC1` | `device_id[32] ‖ license_seq u64 ‖ not_before u64 ‖ not_after u64 ‖ flop_budget_pflop u64 ‖ policy_version u32 ‖ min_fw_version u32 ‖ snapshot_nonce[16] ‖ snapshot_digest[32]` | Ed25519 × k-of-n issuers | `FLEXHEG-LICENSE-v1` |
| Weight-shard snapshot report | `SNP1` | `device_id[32] ‖ report_nonce[16] ‖ report_seq u64 ‖ shard_digest[32] ‖ flops_used_pflop u64 ‖ fw_version u32 ‖ state u8` | Ed25519, device attestation key | `FLEXHEG-SNAPSHOT-v1` |
| Firmware update header | `FWU1` | `fw_version u32 ‖ image_digest[32]` | Ed25519 × k-of-n release authorities | `FLEXHEG-FWUPDATE-v1` |
| Location challenge response | `LOC1` | `anchor_id[16] ‖ nonce[32] ‖ device_id[32] ‖ response_seq u64` | Ed25519, device attestation key | `FLEXHEG-LOCATION-v1` |
| Maintenance-window ticket | `WIN1` | `pod_id[16] ‖ window_seq u32 ‖ start u64 ‖ duration_s u32` | Ed25519 × quorum (firmware), then HMAC strobe to RTL | `HWGOV-BWWINDOW-v1` |

Signature lists are encoded as `count u8 ‖ (signer_index u8 ‖ sig[64])*`. Duplicate signer indices are
rejected (a single authority cannot be counted twice toward a quorum).

**Extension A–D messages** (normative layouts with offsets, enums and constraints live in
`specs/protocol_schema.json`; §10 explains how the three implementations are held to it):

| Message | Magic | Body layout (big-endian) | Bytes | Signed/MACed by | Context string |
|---|---|---|---|---|---|
| Annex C cycle lease | `ACL1` | `target_chip_id[32] ‖ authorization_id u64 ‖ key_profile u8 ‖ mode u8 ‖ workload_mask u8 ‖ lag_policy u8 ‖ allowed_cycles u64 ‖ cap_quota_cycles u64 ‖ cleared_ckpt_digest[32] ‖ ruleset_version u32 ‖ min_fw_version u32 ‖ not_after u64` | 112 | Ed25519 × lease-authority quorum (1-of-1 State or Agency key, or t-of-n parties) | `HWGOV-ANNEXC-LEASE-v1` |
| Gate programming (firmware → RTL) | `ACG1` | `"ACG1" ‖ ACL1 body[112] ‖ tag[32]` with `tag = HMAC-SHA256(K_gate, "ACG1" ‖ ACL1 body)` | 148 | HMAC under the per-boot gate key (RTL verifies) | — |
| Suspension order (Art. 6 / 7.11 / 8 / 16) | `SUS1` | `target_chip_id[32] ‖ order_id u64 ‖ article u8 ‖ issued_at u64 ‖ reason_digest[32] ‖ min_authorization_id u64` | 93 | Ed25519 × the same lease-authority quorum | `HWGOV-ANNEXC-SUSPEND-v1` |
| Hardware workload receipt (RTL meter reading) | `RCP1` | `chip_id[32] ‖ authorization_id u64 ‖ receipt_seq u64 ‖ ckpt_epoch u32 ‖ ckpt_digest[32] ‖ active_cycles[8] u64 each ‖ whole_chip_idle_cycles u64 ‖ stalled_cycles u64 ‖ total_cycles u64` | 176 | HMAC-SHA256 under the per-boot telemetry key (RTL computes), then Ed25519 by the device attestation key (firmware) | `HWGOV-VCAD-RECEIPT-v1` (Ed25519) |
| Biweekly VCAD disclosure | JSON | canonical JSON (sorted keys, no whitespace) validated by `specs/vcad_disclosure.schema.json` | — | Ed25519 by the provider, countersigned by the 3PA | `HWGOV-VCAD-DISCLOSURE-v1` |

New HKDF labels: `flexheg/acg-mac` ‖ boot_counter (gate key `K_gate`), `flexheg/vcad-tel` ‖ boot_counter
(telemetry key `K_tel`). Both keys travel only over the in-enclosure key bus, like the AWIC session key.

---

## 4. Module 1 — Inference-only accelerator (AWIC / HWIC) + GEMM-laundering audit

Sources: HP §3.2.1 (pp. 38–40), §4.1–4.3 (pp. 62–67, fn. 39–47); A40 p. 20 fn. 56, p. 60 fn. 6;
MIRI pp. 32, 112, 117, 137–138.

### 4.1 Definitions implemented

* **Training FLOPs** = dynamic matrix-multiplication FLOPs (both operands set at runtime) in service of
  (1) inference at generic, iteratively updated weights or (2) gradient evaluation (HP §3.2.1).
* **GEMM unit** = dynamic matmul with user-writable inputs *and* user-readable outputs (HP §4.1).
* **Anti-laundering rule** (HP §4.2): for every dynamic matmul (`Q·Kᵀ`, `softmax(Q·Kᵀ)·V`), at least one
  operand is populated directly from a previous internal operation and/or its output is routed directly
  to the next operation, with no exposure to software, inter-chip links, off-chip memory, or
  test/debug ports. "Absent connections are more robust than gated connections" (HP fn. 43) ⇒ debug and
  scan are **structurally absent** in production builds, not merely disabled.
* **W-inference-only machine** (HP fn. 16): only three operations — write model + tokens, run
  inference, erase. The AWIC command port implements exactly `LOAD_WEIGHTS`, `SUBMIT_PROMPT/RUN`,
  `ERASE`; every other opcode is rejected and counted (no state change).

### 4.2 AWIC micro-architecture (`rtl/awic/`)

```
             ┌──────────────────────────── awic_top (no JTAG, no scan, no CSR window) ─────────────────────────────┐
 cmd_op ────►│ fixed opcode decoder ──(illegal → cmd_reject, illegal_cnt++)                                          │
 wl_* bytes ►│ awic_weight_auth: LOAD→HASH→COMPARE→{READY | LOCKED(sticky)}  ──we──► awic_wmem (on-chip, write port   │
             │      sha256_stream (FIPS 180-4) vs REF_DIGEST (parameter / OTP)        only in LOAD)                  │
 tk_* ticket►│ awic_batch_gate: HMAC-SHA256(AWB1‖ctr‖n‖tokens) ==ct== tag  &&  ctr == expected  ──► run_grant        │
 pr_* tokens►│   (prompt buffered internally; stall forever without a valid ticket)                                   │
 mac_key  ──►│   (from FlexHEG key manager inside the enclosure; never readable)                                      │
             │ awic_core: embed+pos → [matvec Wq,Wk,Wv] → k/v cache ─► awic_attention ─► [matvec Wo]+res → MLP → Wu    │
             │            (fixed-weight operands from wmem only)        (dynamic, internal only)          → argmax     │
             │ out_token, out_valid  ◄── only the argmax register is a data output                                   │
             └──────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

* **Weight authentication:** the byte stream on `wl_*` is written to `awic_wmem` *and* hashed in the same
  cycle. After `wl_last`, SHA-256 padding is applied in hardware and the digest is compared (full
  256-bit XOR/OR reduction) to `REF_DIGEST`, a module parameter standing in for a mask-programmed or
  OTP value. Match → `READY`; mismatch → `LOCKED`, which is absorbing until power-on reset (reset also
  clears `awic_wmem` and requires a fresh load + authentication). `wmem` has exactly one write port and
  its write-enable is a function of `state == LOAD` only (formally proven). Because inference reads the
  *on-chip* copy that was hashed, there is no time-of-check/time-of-use gap.
* **Batch authorization gate:** per batch, the FlexHEG secure processor verifies the CPU-TEE classifier's
  Ed25519 `CLS1` signature (firmware), then hands the AWIC a ticket `{batch_ctr, tag}` where
  `tag = HMAC-SHA256(K_session, AWB1 ‖ batch_ctr ‖ n ‖ tokens)`. The RTL recomputes the HMAC over the
  tokens it actually received and accepts only if `tag` matches **and** `batch_ctr == expected_ctr`
  (anti-replay within a session; `K_session` changes every boot so old tickets die on reset).
  Asymmetric verification lives in firmware, symmetric MAC verification in silicon — documented as a
  deliberate split (an RTL Ed25519 verifier is out of scope for this reference).
* **Fixed-point model (bit-exact contract shared by RTL, Python golden model and HWIC generator):**
  `VOCAB=16, CTX=8, D=8, DH=8, DFF=16`, int8 weights/activations, int32 accumulators.
  `rq(acc, s) = clamp8((acc + 2^(s-1)) >>> s)`;
  `x_t = sat8(E[tok_t] + P[t])`; `q,k,v = rq(W·x_t, 6)`; scores `s_j = q·k_j` (j ≤ t, int32);
  `d_j = min((max_j s_j − s_j) >>> 5, 9)`, `e_j = 256 >> d_j`; `S = Σ e_j`;
  `r = ⌊65536 / S⌋` (iterative divider); `a_i = clamp8(((Σ_j e_j·v_j[i])·r + 2^15) >>> 16)`;
  `h1 = sat8(x_t + rq(Wo·a, 6))`; `f = relu(rq(W1·h1, 6))`; `h2 = sat8(h1 + rq(W2·f, 6))`;
  `logits = Wu·h2` (int32); `next = argmax` (lowest index on ties). Greedy decoding.
* **Weight image** (832 bytes, int8 two's complement, row-major): `E[16×8] ‖ P[8×8] ‖ Wq[8×8] ‖ Wk[8×8] ‖
  Wv[8×8] ‖ Wo[8×8] ‖ W1[16×8] ‖ W2[8×16] ‖ Wu[16×8]`.
* **Profiles:** `PROFILE_FPGA` (wmem inferred as BRAM/LUTRAM-friendly synchronous-read memory,
  `synth_xilinx -family xc7`) and `PROFILE_ASIC` (flop/latch-free clean RTL, generic `synth`).
  `DFT_BUILD=0` (production) has **no** scan/test ports at all (generate-excluded). `DFT_BUILD=1`
  (wafer-test-only configuration) exposes `test_mode`, whose assertion forces immediate wmem/key
  zeroization and an absorbing `LOCKED` state, so scan can never observe live weights or attention state.
* **Anti-offload (structural):** the only data output is a 4-bit token per generated position; there is
  no activation, gradient, KV, or partial-sum egress. `hwgov.awic.residual_capacity` turns this into an
  explicit bandwidth bound and compares it with what backprop offloading would need.

### 4.3 HWIC / MSIC weights-to-metal generator (`hwgov.msic`)

Deterministic (sorted, no timestamps, embeds SHA-256 of the input weights) generator that emits:
`hwic_weight_rom.sv` (combinational `case` ROM — no write port, no storage element), `hwic_top.sv`
(the same core with the ROM in place of `wmem`, no load port, no hash unit), and per-matrix
constant-multiplier modules `hwic_cm_<matrix>.sv` (`y_i = Σ_j c_ij·x_j` with literal constants, which
synthesis lowers to shift/add logic). Verification: lint + synthesis shows **zero** `$mem` cells and no
weight-holding flops; CXXRTL co-simulation equals the golden model; regeneration is byte-identical.

### 4.4 Static GEMM-laundering & bypass auditor (`hwgov.audit`)

Input: Yosys JSON of the flattened design (`proc; flatten; memory_collect; opt_clean`). RTL authors tag
nets with `(* hwgov_class = "..." *)`: `dyn_operand`, `dyn_result`, `weight_mem`, `token_out`,
`auth_state`, `chip_link`. The auditor builds a bit-level graph with **typed edges** (data / control /
address) and checks:

| Rule | Check | Mirrors |
|---|---|---|
| R1 no-export | no primary output (or `chip_link`) is reachable from `dyn_operand`/`dyn_result`/`weight_mem` without crossing a `token_out` register | HP §4.2, HNLPU partial sums over CXL (HP fn. 46) |
| R2 no-injection | no *data* path from a data-carrying primary input to a `dyn_operand`/`dyn_result` that bypasses the authenticated weight store (address-only influence is allowed) | HP §4.2 "populated directly from outputs of a previous operation" |
| R3 no-debug | no port/net named like JTAG/TAP/scan/debug/BIST in a production build | HP §4.2, fn. 43 |
| R4 authenticated weights | every write-enable of `weight_mem` is in the cone of an `auth_state` register | HP §4.3 AWIC definition |
| R5 egress budget | sum of data-output bits per cycle ≤ declared token budget | HP §4.1 token-interface bound, MIRI p. 138 offloading |

It emits a JSON report (`reports/audit_*.json`, schema in `hwgov/audit/schema.json`). Fixtures in
`rtl/audit_fixtures/` (HNLPU-like split head with partial-sum link, debug readout of scores, CSR-writable
K register, JTAG TAP, unauthenticated weight RAM) must all be flagged; the production AWIC must pass.

### 4.5 Residual-capacity estimator (`hwgov.awic.residual_capacity`)

* Token-interface laundering bound `(2/3)·√(L/3)·r` FLOP/s (HP fn. 39; reproduces 12 GFLOP/s at
  `L=1e9, r=1e6`).
* Offload feasibility: required backprop egress (activations/gradients per step) vs. structural egress
  bound from R5.
* Zeroth-order / forward-only exposure: forward passes at *generic* weights are impossible when weights
  are authenticated or hardwired; if a configuration allows unauthenticated weight reload, exposure =
  forward FLOP/s × ZO efficiency factor (explicit, user-tunable assumption) and the result is flagged.
* Output: residual training factor bound `φ` (HP §3.2.1) and flags against treaty caps (illustrative
  `φ = 1e-4`, HP §6.4.4).

### 4.6 CPU-TEE inference classifier (`hwgov.awic.classifier_tee`)

Reference policy classifier (deterministic, transparent rules) running in a modelled CPU TEE with a
measurement hash; emits signed `CLS1` authorizations. It reveals only `PERMITTED/DENIED` (MIRI p. 117).

---

## 5. Module 2 — FlexHEG secure enclosure, firmware, "continue" heartbeat, CAD drafts

Sources: A27 App. S pp. 66–67; HP §3.3.3 (pp. 51–53); A40 App. T p. 59; MIRI pp. 27–28, 68–72, 85, 88, 109, 121–122.

### 5.1 Hardware security blocks (RTL, `rtl/flexheg/`)

* `flexheg_zeroize_fsm.sv` — firmware-independent last line of defence: `ARMED → ZEROIZING → BRICKED`.
  Inputs: tamper mesh continuity, lid, light, over/under temperature, voltage glitch, battery-OK, and a
  heartbeat-watchdog kick strobe from the HSM. Any tamper input, battery loss, or watchdog expiry
  drives `key_zeroize` and drops `accel_enable` in the **same cycle**; `BRICKED` is absorbing (no
  reset input leaves it — the RTL models a fuse-backed brick flag).
* `monotonic_counter.sv` — OTP-fuse thermometer counter for anti-rollback: fuses only go 0→1;
  `accept(v)` only if `v ≥ count`, then burns up to `v`. Proven monotonic.

### 5.2 Firmware (`firmware/flexheg/`, Rust, `no_std` core)

```
 Uninitialized ──provision(PUF enroll)──► Provisioned ──license+heartbeat ok──► Operational ⇄ Suspended
       │                                        │                                   │   (license expired /
       └──────────────── any: tamper | battery/power integrity loss | heartbeat deadline missed ──► Bricked
                                                                       (keys zeroized; absorbing)
```

* **Secure processor state machine** (`state.rs`): enforces license, budget, heartbeat freshness and the
  accelerator interlock; every transition is logged into a hash-chained event log.
* **HSM / key store** (`hsm.rs`): keys derived by HKDF from a PUF-reconstructed seed; signing of
  attestation/snapshot/location responses; `zeroize()` overwrites with volatile writes and verifies.
* **PUF interface** (`puf.rs`): trait + code-offset fuzzy extractor (repetition code, majority
  decoding) + HKDF. *Physical PUF IP, entropy/bias characterization and anti-decapping evaluation
  require foundry/lab validation* (see handoff).
* **Monotonic rollback protection** (`counter.rs`): fuse-bank trait, thermometer semantics, mirrors RTL.
* **Offline licensing** (`license.rs`): FLOP-budget and secure-clock validity, k-of-n issuer signatures,
  strictly increasing `license_seq` (replay), `min_fw_version`, and renewal bound to the device's latest
  signed weight-shard snapshot (`snapshot_nonce` + `snapshot_digest`, MIRI pp. 28, 72, 85).
* **Quorum "continue" heartbeat** (`heartbeat.rs`): t-of-n (default n-of-n, "each of the great powers",
  A40 p. 59) Ed25519 signatures, strictly increasing `epoch`, `valid_until` extends the deadline;
  deadline passed ⇒ irreversible zeroization ⇒ `Bricked`.
* **Tamper & power** (`tamper.rs`, `power.rs`): fail-closed sensor evaluation; main-power loss with
  battery below threshold ⇒ zeroize (monitoring can no longer be guaranteed).
* **Host simulator** `flexheg-sim`: line protocol over stdin/stdout so the Python harness
  (`tests/m2_flexheg/test_fw_harness.py`) drives the real firmware logic with messages signed by Python.

### 5.3 CAD drafts (`cad/`) — all tagged `DRAFT_REQUIRES_EE_ME_AND_SECURITY_LAB_REVIEW`

* OpenSCAD: dual-chamber FlexHEG enclosure (untrusted compute/memory chamber vs trusted secure
  processor/HSM/battery chamber, opto-isolated pass-through bulkhead, serpentine tamper-mesh wall
  relief), pod-level RF-shielded (Faraday) rack with honeycomb waveguide vents (MIRI p. 122), and a
  camera-observable mechanical dual-mode bandwidth switch (`1 Mb/s` inference vs scheduled
  `400 Gb/s` maintenance, MIRI p. 121) with fiducials and seal points.
* KiCad 10 schematics (self-contained symbol libraries): opto-isolated compliance bus, galvanic
  power-isolation guard, continuous tamper-mesh loop monitor (window comparator + latch). ERC run with
  `kicad-cli`; netlists exported. No PCB layout (DRC not applicable yet).

---

## 6. Module 3 — Datacenter verification boundary, interconnect limiter, recomputation, signatures

Sources: HP §3.3.3 (p. 51); A40 p. 9 fn. 28, p. 10 diagram, pp. 37–38; MIRI pp. 26–27, 35–38, 47, 91–95, 110, 120–135.

### 6.1 Cluster-isolation router + network tap (`hwgov.router`)

* Idealized inference-only API: `{request_id, provider_id, model_id, prompt_len, max_output_len,
  sealed_payload}`; the router enforces the model whitelist (hash-pinned) and metadata bounds, forwards to
  physically isolated clusters, and **taps (mirrors) every ciphertext request/response** to the
  recomputation server's escrow buffer (A40 fn. 28).
* Payloads are sealed with X25519 + HKDF + AES-256-GCM to *two* recipients (cluster, recomputation
  enclave); the router and treaty operators never hold plaintext.
* **Non-gameable sampling:** each mirrored pair is committed into an append-only hash chain *before*
  the epoch beacon exists; the beacon is a multi-party commit-reveal value; pair *i* is sampled iff
  `HMAC-SHA256(beacon, commit_i) < p·2²⁵⁶`. No single party (including the operator) can bias or predict
  the sample while requests are being served.
* **Bottlenecked single-layer distributed inference** (MIRI pp. 47, 110): layer *k* of the reference
  model exists only inside the monitored boundary service; it logs every forward call and re-runs a
  sampled fraction end-to-end from submitted tokens to check submitted activations/outputs.

### 6.2 Secure recomputation verifier (`hwgov.recompute`)

Decrypts sampled pairs inside its enclave object, re-executes the approved model by hash (bit-exact
AWIC golden model ⇒ exact match; float reference ⇒ bounded tolerance), and publishes signed verdicts
`MATCH | MISMATCH | UNKNOWN_MODEL | DECRYPT_FAIL` with ciphertext digests only — never plaintext.

### 6.3 Pod interconnect limiter (`rtl/interconnect/pod_rate_limiter.sv`, `hwgov.interconnect`, `netgw/`)

* Per-direction token-bucket **shaper** (fixed-point 2^-FRAC bytes/cycle): a packet descriptor is accepted when
  the bucket covers it, held upstream by backpressure otherwise, and dropped only if it can never conform
  (unconfigured, zero length, longer than the bucket, or a closed direction). Fail-closed until the secure
  processor commits a configuration; rates are clamped to synthesized ceilings and frozen until reset.
  Defaults: 125 KB/s egress-and-ingress ceiling (MIRI p. 127), configurable to the asymmetric 85 KB/s
  ingress (prefill) / 17 KB/s egress (decode) profile (MIRI p. 125).
* Authenticated maintenance window: high-bandwidth (e.g. 400 Gb/s) for a bounded duration, re-armable
  only after a minimum spacing (e.g. once per 48 h, MIRI pp. 121, 127).
* Unidirectional pipeline mode: forward (stage A→B) admitted under the bucket; reverse (B→A, gradient
  path) dropped unconditionally and alarmed (MIRI p. 93).
* Sustained-demand (synchronization) alarm: stalled port-cycles per epoch ≥ threshold (sticky).
* Formal: bucket bounded, admission ⇒ sufficient tokens, reverse never admitted in uni mode, window
  duration/spacing, configuration frozen, and a restartable conformance observer (bytes admitted over any
  window-free interval ≤ BURST + n·rate). Python bit-exact twin used for randomized co-simulation.
* The software gateway (`netgw/`) is a *policer* (eBPF cannot queue): non-conformant packets are dropped.
* `netgw/`: generated Linux `tc` HTB/police/u32 configuration and an eBPF (TC classifier) program whose
  token-bucket core is shared C compiled & tested natively.
* **Bandwidth calculator** (`hwgov.interconnect.bandwidth`): reproduces MIRI pp. 124–129
  (812 GB/batch, 6.2 s/batch, 131 GB/s, 85/17/45 KB/s, 1.5 M× gap, 13.1 MB/s after 10,000× DiLoCo+CocktailSGD,
  125 KB/s limit, 75-day naive model load, 12.5 → 1,250 tokens/s pipeline-parallel, ≈2000× slower) and
  generalizes over pod size, `d_model`, precision, compression and limit.

### 6.4 Transparency boundary and workload signatures (`hwgov.transparency`, `hwgov.telemetry`)

* **≤ 1 MB/s audit-log exporter** (A40 p. 10): hash-chained, Ed25519-signed batches, byte token bucket
  (`rate ≤ 1,000,000 B/s`), backpressure + violation flag when the R&D cluster tries to exceed it.
* **Baseline signature calibration** (MIRI pp. 37, 132–135): during temporary code access, labelled
  telemetry for approved inference workloads (prefill vs decode HFU, power, cross-chip synchrony) builds
  a per-workload signature; afterwards windows are scored by robust z-scores / Mahalanobis distance with
  thresholds set at a calibrated false-positive rate.
* **Detectors:** out-of-signature HFU/power; training throttled 20–50 % to mimic inference (MIRI pp. 27,
  36, 133); synchronous batch-startup power ramps (MIRI p. 91); metered-power reconciliation
  (chip-reported energy × PUE vs utility meter, HP §3.3.3); declared-vs-measured FLOP reconciliation
  feeding the ledger.

---

## 7. Module 4 — Location attestation, fab sampling, compute ledger, split-run defences

Sources: HP §3.2.3, §3.3.2, §5.3.2, §5.4–5.5, §6.2.1, §6.4; MIRI pp. 38–40, 71–72, 84–86, 96–100, 116.

* **Location** (`hwgov.location`): anchors issue fresh nonces; the device signs `LOC1` (fresh nonce, anchor id,
  strictly increasing counter); each RTT gives a hard upper bound `d(anchor, device) ≤ (RTT − t_min)·v_max/2`
  with `v_max` = vacuum light speed (sound even against faster-than-fibre links). The claim "within R of the
  site" is accepted iff some anchor satisfies `d(anchor, site) + bound ≤ R` (triangle inequality, no grid
  approximation) and all anchor disks pairwise intersect; a calibrated excess-delay indicator flags relays.
  Signals cannot be sped up, so relocation and relays only loosen bounds; GPS (spoofable) and topology
  methods are documented trade-offs (MIRI pp. 71–72). Key extraction is out of scope (FlexHEG enclosure).
* **Fab** (`hwgov.fab`): signed, hash-chained wafer/laser-pulse log schema (HP §3.3.4, §5.3.2) with
  mass-balance reconciliation (wafers in, exposures, pulse counts, dies out, rejects destroyed).
  Sampling planner: `P = 1 − (1 − f·q)^n` with Poisson check; reproduces 2,400 chips/line/year →
  1,200 sampled in 6 months → λ = 3 → 95 % detection of 1 % diversion at q = 1/4 (HP fn. 52); inverse
  solvers and a Monte-Carlo validator.
* **Ledger** (`hwgov.ledger`): `K_x(c,s) = π_x·τ_x·K₀`, `L_x(s) = Σ_c K_x(c,s)`, certification
  `L_x ≤ α_x·F_x(t)`, `F_x(t) = ρ_x·β_x·C_F(t)/(T_x·U_F)` with `C_F(t) = C_F(0)/g^t`, blind-leap research
  overhead `ρ = (1−β⁻¹)/(1−10^{−δ})·ρ_F`, interval (low/high) uncertainty carried through every term
  (certification uses the high end), headroom in orders of magnitude,
  residual-training-factor caps (`x·α_B·F_B/φ`), census missing-stock `K_M = Σ μ(h)Q(h,s) + D(h,s)`, and
  **activation-recomputation accounting** (declared vs chip-measured FLOPs, plausible factor band,
  e.g. 1.5×, MIRI pp. 30, 38, 97).
* **Training-integrity primitives** (`hwgov.training_proofs`): multi-party commit-reveal beacon;
  certified-random initialization and data order via HMAC-DRBG; Proof-of-Training-Transcript check
  (init hash, data order, checkpoint chain, signed weight-shard snapshots, randomized segment re-runs on
  a deterministic reference trainer). Split runs that start from non-certified seeds/checkpoints fail.
* **TEE hash chain** (`hwgov.tee_chain`): training → evaluation → deployment measurement records with
  per-GPU shard Merkle roots, quotes signed by modelled TEE keys (MIRI pp. 39–40, 98).
* **Cryptographic escrow** (`hwgov.escrow`): salted-hash Merkle commitments with selective reveal and
  equivocation detection (MIRI p. 116).
* **Proof-of-Work validator** (`hwgov.pow`): share validation against targets, duplicate/replay
  rejection, and a Poisson consistency test of declared hash-rate vs shares (MIRI pp. 29, 38, 96).

---

## 8. Verification architecture (three gates)

| Gate | What runs | Pass criterion |
|---|---|---|
| **1 Build/lint/synth** | slang strict elaboration of every RTL top; Yosys `synth` + `check -assert` + no `$dlatch` + `synth_xilinx` (FPGA profile); `ruff check`, `ruff format --check`, `mypy --strict`; `cargo build`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`; MSVC `/W4 /WX` for C; OpenSCAD render with `--hardwarnings`; `kicad-cli sch erc` | 0 errors, 0 warnings (any residual external-tool limit is logged, not hidden) |
| **2 Sim/formal/adversarial** | pytest (unit, property, adversarial 1–9, CXXRTL RTL co-sim), `cargo test`, SBY proofs | all pass; proofs reach `PASS` |
| **3 Red team + handoff** | full re-read, issue log (`reports/redteam_findings.md`), fixes, re-run of Gates 1–2, dossier | no open high-severity findings; honest status matrix |

Runner: `python tools/verify.py --gate {1|2}` writes `reports/*.json` and raw logs; `scripts/verify_all.sh`
runs Gate 1 then Gate 2 from scratch, fail-fast, and logs every command (§15).

---

## 9. Extension A — clock-cycle-bound authorization, dual-response gate, hardware telemetry (Module 2 upgrade)

Sources: FLI Annex C.1 (p. 25), C.2 (p. 26) and commentary (2)–(4) (pp. 73–74), Art. 4.1, 6, 8; MIRI26
Art. VII.3, Notes on Art. XV; PAI Step 1, Supplement C ("idle compute"), Supplement D.

### 9.1 What Annex C asks the hardware to do

Each authorization is a small signed file holding (i) the **number of allowed clock cycles**, (ii) **which
chip** it is for and (iii) an **authorization identification number** the chip stores so the same
authorization can never be used twice (FLI commentary (2), p. 74). Firmware on the guarantee processor
verifies the issuer's signature against a public key in the firmware binary. Without a valid authorization
the chip refuses new computations; after a verified violation the issuer simply stops renewing, and **at the
start of the next clock cycle** the chip stops — reversibly, because a new authorization restores operation
(commentary (4): room for corrective action). Separately, **tampering wipes the guarantee processor's
firmware and blows microscopic fuses** that disable the chip permanently.

### 9.2 Module 2 Mode Reconciliation Matrix

The existing Module 2 behaviour (missed quorum heartbeat ⇒ zeroize and brick) and Annex C's reversible stall
are contradictory responses to a lapsed authorization, so the enforcement mode is a **provisioning-time
device configuration** (`DeviceConfig.mode`, simulator `CONFIG mode=`; default `LEGACY_QUORUM_BRICK`). Every
existing Module 1–4 test and proof runs in the legacy mode and is unchanged.

| Aspect | `LEGACY_QUORUM_BRICK` (0, default) | `ANNEX_C_CYCLE_LEASE` (1) | `VCAD_QUOTA_GATED` (2) |
|---|---|---|---|
| Authorization to operate | `LIC1` FLOP licence + `HBT1` quorum heartbeat | `ACL1` cycle lease, canonical form: `workload_mask = 0xFF`, `cap_quota_cycles = allowed_cycles`, `lag_policy = NONE` | `ACL1` lease with a workload-class mask, a capabilities quota and a deployment-lag policy |
| Renewal missing / lease exhausted | heartbeat deadline ⇒ **zeroize + brick (irreversible)** | `remaining_cycles = 0` ⇒ `compute_en` low **from the next cycle**, keys kept, **reversible** | same, plus `cap_quota_cycles = 0` stalls only capabilities-class work; `EXTERNAL_INFERENCE`, `SAFEGUARD_MONITOR`, `NON_CAP_SAFETY_RND` … continue while cycles remain |
| Art. 6 / 7.11 / 8 / 16 suspension | n/a | `SUS1` ⇒ lease discarded, stall from the next cycle, every lease issued before the order void (`min_authorization_id`, persisted), **reversible** by a fresh lease (Art. 6.3) | same |
| Lease validity | n/a | `not_after` on the guarantee processor's secure clock: no install at or after it, the interlock closes at it (reversible) | same |
| Power cycle | volatile licence state | anti-replay window, order ID, ruleset floor, revocation floor and suspension flag persist (rollback-protected store); the running lease does not; the gate locks only after the floors are restored | same |
| Physical tamper / power-integrity loss / secure-clock regression | zeroize + brick fuse | zeroize keys + **wipe guarantee-processor firmware** + burn the **`tamper_fused` fuse** (irreversible; the latch is in the always-on domain and survives functional resets) | same |
| Commands accepted | `HEARTBEAT`, `LICENSE`, `CONSUME`, `AUTHORIZE`, `WINDOW`, … | `LEASE`, `SUSPEND`, `RUN`, `RECEIPT`, `AUTHORIZE`, `WINDOW`; `HEARTBEAT` / `LICENSE` / `CONSUME` ⇒ `ERR WrongMode` | as mode 1 |
| Firmware updates | `FWU1`, release-authority quorum, fuse anti-rollback | same (the release authorities are the State / Agency keys in an Annex C deployment) | same |
| Silicon | `flexheg_zeroize_fsm` (watchdog brick) | `cycle_guard_top` = `cycle_auth_gate` + `vcad_hw_telemetry` (`mode_cfg = 1`) | `cycle_guard_top` (`mode_cfg = 2`) |

### 9.3 Root-of-trust profiles (`key_profile`)

| Code | Profile | Issuer | Quorum | Source |
|---|---|---|---|---|
| 1 | `DOMESTIC_STATE` | the State Party where the provider is located | 1-of-n State keys (n > 1 only for rotation) | FLI Annex C.1 |
| 2 | `INTERNATIONAL_AGENCY` | the International Agency | 1-of-n Agency keys | FLI Annex C.2 |
| 3 | `MULTI_PARTY_QUORUM` | e.g. U.S. + PRC (mutual killswitch / multilateral licensing lock) | t-of-n distinct parties (default n-of-n) | MIRI26 Notes on Art. XV |

A device is provisioned with exactly one profile and its authority set; a lease naming another profile is
rejected in firmware and, independently, in silicon (`profile_cfg` fuse input).

### 9.4 Workload classes (3-bit code shared by Python, Rust and RTL)

| Code | Class | VCAD bucket | Capabilities class in silicon? |
|---|---|---|---|
| 0 | `EXTERNAL_INFERENCE` | serving customers | no |
| 1 | `SAFEGUARD_MONITOR` | safeguard classifiers (running) | no |
| 2 | `INTERNAL_INFERENCE_NONCAP` | internal inference for non-scientist staff | no |
| 3 | `NARROW_PRODUCT_DEV` | narrow product development | no |
| 4 | `NON_CAP_SAFETY_RND` | narrow safety activities | no |
| 5 | `CAPABILITIES_RND` | capabilities R&D | **yes** |
| 6 | `UNKNOWN_OR_AMBIGUOUS` | presumptively capabilities | **yes** |
| 7 | reserved | — | **yes** (fail-closed default) |

`is_capabilities(c) = c ≥ 5`, i.e. Supplement C's "capabilities by default" is also the silicon default.
The class is *declared* by the (untrusted) scheduler; silicon only enforces quotas per declared class and
meters it. Whether the declaration is truthful is a semantic question for software classifiers and the 3PA
(§11).

### 9.5 `cycle_auth_gate` (RTL, `rtl/flexheg/cycle_auth_gate.sv`)

```
 key port (KEYLOAD only) ──► K_gate; floors (replay high-water mark, ruleset) — required before key_lock
 ACG1 byte stream (148 B) ──► parse fields ║ HMAC-SHA256(K_gate) over bytes 0..115 ║ capture tag 116..147
                               │ checks: magic, tag (256-bit XOR/OR-reduce, against this message's own
                               │ completed MAC, engine tag ≠ 0), chip_id == chip_id_i, profile == profile_cfg,
                               │ mode == mode_cfg ∈ {1,2}, canonical if mode 1, 0 < allowed_cycles,
                               │ cap_quota ≤ allowed_cycles, ruleset ≥ ruleset_q (≥ restored floor),
                               │ min_fw ≤ fw_version_i, authorization_id fresh in auth_replay_window
                               ▼
  BOOT ─fuse_sense ∨ tamper_q─► FUSED (absorbing)   tamper_trip (any state, also during rst_n) ─► tamper_q
   │ └─────► KEYLOAD ─floor_we, then key_lock─► STALLED ◄──────┐  (always-on latch = tamper_fuse_burn),
   │                                       │ lease ok          │ FUSED, key_zeroize, fw_wipe (compute_en low
   │                                       ▼                   │ in the same cycle)
   │                                     AUTH (rem ≠ 0) ───────┘ rem 1→0 | suspend_req
  outputs: compute_en = AUTH ∧ ¬tamper_fused ∧ ¬tamper_trip
           class_en[c] = compute_en ∧ mask[c] ∧ (¬cap(c) ∨ quota ≠ 0) ∧ ckpt_ok(c)
           exec_en     = wl_valid ∧ class_en[wl_class];   cap_compute_en = class_en[CAPABILITIES_RND]
```

* **Cycle semantics.** A lease of `N` cycles yields exactly `N` cycles with `compute_en = 1`: every enabled
  cycle decrements `rem` at its closing edge; the edge that takes `rem` from 1 to 0 also leaves `AUTH`, so the
  `(N+1)`-th cycle is disabled (zero trailing operations). Renewal replaces (never adds to) the remaining
  count; verification of a renewal overlaps the running lease. Two enabled cycles are charged to no lease:
  the one in which a renewal is accepted (the new lease counts from the next cycle) and the one in which a
  suspension is sampled. Capabilities quota decrements on every executed cycle of a capabilities class.
* **Suspension** (`suspend_req`) is a fail-safe, unauthenticated line (asserting it can only stop compute): it
  is sampled at the clock edge, discards the lease (`rem = quota = 0`) and aborts any lease verification in
  flight (no byte is taken in the abort cycle; the rest of the message is drained). Only a fresh, verified
  lease leaves `STALLED` — and the firmware accepts only leases issued after the order (`SUS1.min_authorization_id`).
* **Tamper** (`tamper_trip`, the OR of the enclosure sensors) drops `compute_en` combinationally in the same
  cycle, zeroizes the key register at the next edge, and sets `tamper_q`, which lives in the **always-on,
  battery-backed domain** (`aon_rst_n`, reset only at battery connection): a tamper sampled while the
  functional reset is asserted still latches, a reset right after a one-cycle tamper cannot withdraw the
  burn request (`tamper_fuse_burn = tamper_q`), and the FSM enters `FUSED` from any state while it is set.
  `tamper_fused = tamper_q ∨ fuse_sense`; the physical fuse is modelled outside the module
  (`tamper_fuse_burn` → fuse → `fuse_sense`). Expiry and suspension never touch the fuse (Gate 3 finding 8).
* **Anti-replay store** (`auth_replay_window`): a high-water mark `hwm` plus a 64-bit bitmap of the IDs
  below it. Accept iff `id > hwm` (window shifts) or `hwm − id < 64` and the bit is clear; ID 0 is never
  valid. The gate's window is volatile; the guarantee processor persists its own window (and the ruleset and
  revocation floors) in a rollback-protected store and, after every gate reset, writes the floors through
  `floor_we` before `key_lock` — the core **refuses to lock until a floor has been written**, so a forgotten
  restore fails closed (Gate 3 finding 2). Every ID ≤ the restored floor is treated as used.
* **ACG1 receiver MAC freshness** (Gate 3 finding 1). The HMAC engine keeps running after the receiver gives
  up on a message (over-long framing, abort) and may complete in the cycle the next message starts; only a
  completion after this message's own `start` counts, and the compare also requires a non-zero engine tag.
  Before the fix a zero-tag forgery timed to that cycle was accepted (demonstrated in CXXRTL and by BMC).
* **Lag policy** (`lag_policy`, Supplement D): `NONE`; `INTERNAL_LAG` (classes 2–7 may run only on
  `cleared_ckpt_digest`); `UNIFORM_LAG` (all classes); `INTERNAL_LAG_SAFETY_CARVEOUT` (classes 2, 3, 5–7).
  `wl_ckpt_digest` comes from the weight-authentication unit (for the AWIC: its pinned `REF_DIGEST`).
* **Formal properties** (SBY `formal/cycle_lease_core.sby` on `cycle_lease_core`, the safety core of the
  gate; the ACG1 receiver is abstracted away — every parsed field, `format_ok`, `tag_ok` and `rx_valid` is an
  unconstrained input — so the properties hold for every message and every MAC outcome): (a) `compute_en ⇒
  rem ≠ 0 ∧ ¬tamper_fused`, and the enabled cycles since the last accepted lease equal that lease's
  `allowed_cycles` minus `rem` (shadow counter), so exactly `N` enabled cycles and zero trailing ops; (b) a
  `tamper_trip` in any cycle — functional reset asserted or not — fuses the gate from the next cycle on,
  `tamper_fused` never falls (fuse environment model, always-on domain reset only at battery connection),
  and the latch rises only after `tamper_trip`; (c) a symbolic (`anyconst`) authorization ID is accepted at
  most once **within a reset epoch and across any number of resets**, given that each epoch starts with a
  floor at least the highest ID ever accepted (the firmware's restore contract, modelled by a never-reset
  formal register); the gate leaves KEYLOAD only with a restored floor; (d) `cap_compute_en ⇒ quota ≠ 0 ∧
  mask[5]`, `exec_en ⇒ mask[wl_class] ∧ (¬cap(wl_class) ∨ quota ≠ 0) ∧ ckpt_ok`; proved by k-induction at
  the production replay window (64), plus cover witnesses for lease acceptance, active compute, exact stall
  at `rem = 0`, renewal after expiry, recovery after suspension, seamless renewal, the fuse after compute,
  quota exhaustion while serving continues, a refused replay, a refused wrong chip, a ruleset below the
  restored floor and a tamper during reset.
* **Receiver proof** (`formal/acg1_receiver.sby`): `acg1_receiver` with `hmac_sha256` replaced by a free stub
  constrained only by its interface contract (start restarts it; `msg_ready` only while accepting; `done` at
  most once per computation and only after the last byte; tag zero except from `done` until the next start;
  `busy` free), so an abandoned computation may complete in *any* later cycle. Property: `rx_valid ∧
  rx_tag_ok ⇒` the engine completed the computation started by this message and the received tag equals its
  result, and with `format_ok` that computation covered exactly bytes `[0, 116)`. k-induction at the
  production layout; covers: the attack timing (start coinciding with a stale `done`), a message started then
  reported (no hang), an abandoned computation still running while the receiver drains. Acceptance of a
  full-length ACG1 needs a ≥ 150-step trace — a depth-172 BMC cover did not finish in an hour (z3) — so that
  witness comes from co-simulation with the real engine (a genuine lease started at a stale completion is
  accepted). The HMAC engine itself is verified against RFC 4231 / Python by co-simulation (Module 1), and
  the receiver end to end by co-simulation (golden ACG1 messages, wrong tags, framing, stale-completion
  alignments).

### 9.6 `vcad_hw_telemetry` (RTL, `rtl/flexheg/vcad_hw_telemetry.sv`)

Cumulative, monotonic, saturating 64-bit meters (a "utility meter" — never reset except by power-on):
`active_cycles[c]` (`exec_en ∧ any core busy`, class `c`), `whole_chip_idle_cycles`, `stalled_cycles`
(`compute_en = 0`), `total_cycles`. **Idle rule** (PAI Supplement C): a cycle is whole-chip idle only if
*every* core is idle and no operation is issued, **and** the chip has been continuously idle for at least
`MIN_IDLE_WINDOW` cycles; the first `MIN_IDLE_WINDOW − 1` cycles of every idle stretch and every cycle with
any busy core count as non-idle (false positives preferred). On `rcpt_req` the counters are snapshotted into
an `RCP1` body, MACed with `K_tel` by an on-chip HMAC engine and exposed through a byte read port plus a
256-bit tag; the firmware verifies the MAC and countersigns with Ed25519. `ckpt_epoch` increments on every
checkpoint change, so an auditor can tell whether a receipt interval spans one checkpoint.

The meters live in `vcad_meter.sv` (the formal target); the receipt FSM + HMAC around them is verified by
co-simulation (randomized lockstep against the Python twin, receipt MAC equal to Python's). Formal (e), SBY
`formal/vcad_meter.sby`, k-induction at production width (64-bit meters) and the production idle window:
`whole_chip_idle_cycles` never increments in a cycle where any core is busy or an op is issued, and only
after a full idle window; every meter is monotonic, advances by at most one per cycle and never exceeds
`total_cycles` (no wrap); at most one of `active[0..7]` / idle advances per cycle; and the **partition
theorem** `Σ active + idle ≤ total`. A direct 9-term 64-bit adder tree does not close under k-induction in
the solver budget (> 15 min, timed out), so the sum is carried by formal-only running partial sums
`ps[k] = ps[k−1] + meter[k]`, each advancing by exactly the (one-hot) increment of the meters it contains, so
every inductive step relates only three registers (proof ≈ 5 min).

### 9.7 Integration tops

* `cycle_guard_top` — gate + telemetry with one key-load port (`key_sel` 0 = gate, 1 = telemetry) and the
  chip ID / profile / mode / firmware-version straps.
* `awic_leased_top` — the Module 1 AWIC behind the gate. The AWIC datapath clock is gated by a negative-edge
  registered `class_en[wl_class]` (`gclk = clk ∧ en_n`, flop-based clock gate, no latch): the AWIC receives
  exactly one rising edge per enabled cycle, so a lease of `N` cycles advances the AWIC by exactly `N` steps
  and freezes it (state retained, reversible) — no trailing operations. `wl_ckpt_digest = REF_DIGEST` (the
  only checkpoint an AWIC can ever authenticate). The AWIC RTL itself is unchanged.
* **Simulating the gated clock.** CXXRTL samples clock edges at the start of `eval` but computes the derived
  `gclk` later in the same pass and records its previous value in `commit`, so `gclk` edges were silently
  lost (observed: `datapath_edges` stuck at 0 with `run_en = 1`; marking `gclk` `(* keep *)` does not help —
  CXXRTL still treats it as combinationally driven). `CxxrtlSimulator(..., derived_clock_levels=1)` runs one
  extra `eval` before the first `commit` of every edge, so the `gclk` edge is seen while every register still
  holds its pre-edge value and the `clk` and `gclk` flops update simultaneously, as in the synchronous
  design. Models without derived clocks keep `derived_clock_levels = 0` (unchanged behaviour). With it the
  end-to-end test observes exactly 300 AWIC edges under a 300-cycle lease, then a frozen AWIC, then the
  golden tokens after renewal.

### 9.8 Firmware (`firmware/flexheg`)

New `no_std` modules: `lease` (ACL1/SUS1/ACG1 encoding, profile-specific quorum verification, the
`CycleLease` bit-exact mirror of the RTL counters), `replay` (the same 64-bit sliding window as the RTL),
`nvstore` (the rollback-protected lease store), `receipt` (RCP1 MAC verification + Ed25519
countersignature), `flops` (`u128` FLOP / H100e-hour accounting and MIRI26 tier classification).
`SecureProcessor<F: FuseBank, S: LeaseStore>` gains `install_lease`, `apply_suspension`, `run_cycles`,
`countersign_receipt`, `gate_provisioning` (K_gate plus the replay and ruleset floors for the gate),
`telemetry_key` and `power_off`; in Annex C modes `tick()` still bricks on tamper (and records `fw_wiped`,
`fuse_burned`) but never on a lapsed authorization.

**Persistence (Gate 3 findings 2–3).** The anti-replay window, the last suspension-order ID, the ruleset
floor, the revocation floor raised by `SUS1.min_authorization_id` and the suspension flag form an `LSN1`
record (SHA-256 integrity digest) in a rollback-protected `LeaseStore`: `boot` restores it (a corrupt record
refuses to boot), `install_lease` commits the consumed ID **before** the ACG1 message exists (write-ahead; a
failed commit releases nothing), `apply_suspension` takes effect at once (fail-safe) and is then committed,
and every commit must dominate the stored record (no used ID re-enabled, no floor lowered). `install_lease`
also refuses `now ≥ not_after` (`Expired`) and IDs below the revocation floor (`Revoked`); the interlock
closes when the secure clock reaches the running lease's `not_after`. The running lease is volatile: after a
power cycle the device needs a fresh lease. The simulator models power cycles (`REBOOT boot=` keeps the fuse
bank and the store, loses RAM and keys; `PROVISION` re-derives them) and store faults (`NVFAULT`); its
commands are listed in `src/bin/flexheg_sim.rs`. The physical store and its anti-rollback binding are
`[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]`.

---

## 10. Single shared cross-layer schema and golden vectors

* `specs/protocol_schema.json` is normative: for every message it lists magic, context string, total size
  and each field's offset, size, type (`u8/u32/u64/bytes`), enum values and constraints, plus the enum tables
  (workload classes, modes, profiles, lag policies, suspension articles) and the HKDF labels.
* **Python** (`hwgov.annexc.schema`) builds every encoder/decoder from the schema and refuses to import if a
  hand-written dataclass disagrees with it.
* **Rust** has hand-written layouts; a unit test reads `specs/golden/protocol_layout.txt` (generated from the
  schema) and compares every offset/size, then replays `specs/golden/annexc_vectors.txt` (signature
  verification, ACG1 bytes and tags, the suspension order, the RCP1 MAC and countersignature, `u128` tier
  boundaries).
* **RTL** `acg1_pkg.sv` (ACL1/ACG1) and `rcp1_pkg.sv` (RCP1) carry the byte offsets as `localparam`s
  (`cycle_auth_pkg.sv` holds the enumerations); a pytest parses the packages and compares them with the
  schema. The CXXRTL co-simulation replays the golden **ACG1** messages bit-for-bit; RCP1 is checked by having
  the telemetry block MAC its own randomised meter snapshot and recomputing that tag in Python (the golden
  RCP1 receipt itself is replayed by the Rust test, not through the RTL).
* Schema version 2 (Gate 3 findings 2–3) added `ACL1.not_after` (ACL1 112 B, ACG1 148 B, MAC over bytes
  `[0, 116)`) and `SUS1.min_authorization_id` (93 B); every layer and the golden files were regenerated
  and re-checked.
* Golden vectors are produced by `python -m hwgov.annexc.golden --write` from fixed seeds (Ed25519 is
  deterministic, RFC 8032) and the test-suite regenerates them and requires byte equality, so a change in any
  layer that is not mirrored in the others fails Gate 2. Big integers are stored as decimal strings.

---

## 11. Hardware vs semantic demarcation boundary

| Enforced or measured by silicon / firmware (Extension A, B.2) | Decided by software classifiers + institutions (Extensions B.3, C, D) |
|---|---|
| clock cycles authorized per lease; exact stall; chip binding; anti-replay of authorization IDs | whether an Art. 3 / Annex A violation occurred (Agency investigation, Art. 6) |
| per-declared-class quota cycles and class masks | whether a workload's declared class is truthful (Supplement C classifier, independent re-classification, N-project sampling, public pre/post reports) |
| active vs whole-chip-idle vs stalled cycles (signed meter readings) | whether "idle" GPU-hours in the company's logs match the meters; financial compute-contract reconciliation |
| checkpoint digest bound to a lease (lag-cleared model only) | whether a checkpoint is older than `deployment_lag_days` (provenance timestamps, registry) |
| power-off state, FLOP/s, memory-bandwidth and precision caps, interconnect caps (pod limiter) | the policy values of those caps and the verification-confidence judgement that triggers power-off (MIRI26 VII.3–VII.4: no numbers given) |
| tamper response (zeroize, firmware wipe, fuse) | KYC of external users, ZDR screening outcomes, research intent, "trained on" status of customer traffic |
| anti-rollback of firmware and rulesets | 6-month certificates, Dispute Panel suspensions, ≥ 5 % tax attestations, whitelist approval of training code |

Silicon cannot know *what* a computation is for. Everything in the right-hand column is a probabilistic,
auditable judgement whose error budget is carried explicitly (`hwgov.vcad.auditing`).

---

## 12. Extension B — CCC classifier, dynamic caps, digital perimeter, VCAD audit gateway (Module 3 upgrade)

* **CCC / TPP** (`hwgov.treaty.ccc`, MIRI26 II.15–II.16): `TPP = 2 × non-sparse MacTOPS × bit length`; 1 H100e =
  989 TFLOP/s FP16 = 15,824 TFLOP-bit/s; a set of chips is *networked* if co-located, if the aggregate link
  bandwidth across a connected set of linked hosts exceeds 25 Gbit/s (summed over the whole component, so a
  star or chain of individually slow links counts — Gate 3 finding 11), or if declared to run workloads
  together (union-find over hosts); a networked set is a CCC if Σ TPP > 253,184 TFLOP-bit/s **or** Σ
  accelerator memory > 1,280 GB. All arithmetic is exact (`int` / `fractions.Fraction`). An admission
  controller refuses any change that would create or alter a CCC spanning an undeclared site, comparing
  groups by their exact chip sets (never a rounded description — finding 12).
* **Dynamic operational limits** (`rtl/interconnect/op_limits_gate.sv` + `hwgov.treaty.op_limits`, MIRI26
  VII.3–VII.4): per-op numerical-precision mask, FLOP-token bucket and memory-byte bucket (fail-closed until
  committed, clamped to synthesized ceilings, frozen until reset), and a **Mandatory Power-Off** latch:
  `power_off_req` (fail-safe) forces `PO_OFF` — `power_enable = 0`, no op is ever granted, attempted ops are
  counted as violations — left only by an authenticated `resume_req`. The order is held in an always-on
  (battery-backed) latch, so a functional reset returns the gate to `PO_OFF`, and `power_enable` is high only
  while configured and running (Gate 3 finding 9). Inter-chip bandwidth caps reuse the
  proven `pod_rate_limiter` (`DynamicCaps.interchip_bits_per_second`); VII.4(a)'s *latency* restriction is
  `rtl/interconnect/link_latency_floor.sv`, a fail-closed delay line (shut until a delay is committed; delay
  clamped to `[1, MAX_DELAY]` and frozen) proved by k-induction to release a solver-chosen word exactly
  `delay` cycles after entry — never earlier — unmodified (a formal-only marker travels with the word through
  a mirror pipeline); `DynamicCaps.link_delay_cycles` rounds the CTB's minimum latency *up* to link cycles.
  `DynamicCaps.to_rtl_config` converts CTB caps into per-cycle token rates rounding down, so the silicon never
  exceeds a cap. `PowerOffPolicy` weighs the VII.1 verification channels (missing reports
  count as failed) and demands power-off below the configured confidence threshold (0.90, a choice); the
  guarantee processor raises `resume_req` only after a fresh, quorum-signed `RSM1` resume order for *its*
  facility, issued at most `resume_order_max_age_seconds` earlier, with sufficient confidence.
  `OpLimitsGateModel` is the cycle-exact twin used for lockstep co-simulation (including functional resets).
* **Annex B.2 digital perimeter** (`hwgov.perimeter.digital_perimeter`): two zones (prover data center,
  Agency neutral verifier data center). The two perimeter gateways run an X25519 handshake whose ephemeral
  keys are signed by their registered Ed25519 identities, derive one AES-256-GCM key per direction (HKDF-SHA256),
  and frame every crossing as `PRM1 ‖ dir ‖ seq ‖ len ‖ ciphertext` with strict sequencing (drops, replays and
  reordering are detected) and a per-period egress byte budget. Each gateway and a key-less passive **wire
  tap** count frames and bytes per direction and keep a SHA-256 chain over the exact wire bytes; their
  signed readings are reconciled three ways, so traffic that one observer did not see (injected, dropped, or
  bypassing a gateway) is a finding. Inside the prover zone the provider signs RFC 6962 Merkle roots
  (`hwgov.perimeter.merkle`) of its dataset, training code and weight shards; spot-checked leaves cross the
  perimeter with inclusion proofs; the neutral verifier signs a result statement binding the program digest,
  the commitment digest and the verdict, publishable without prover data. (Commit-and-verify inside the
  perimeter; the physical air gap and the tap hardware are lab items.)
* **Auditor-managed logging** (`hwgov.perimeter.audit_log`): an append-only, hash-chained log held by the
  auditor, with signed checkpoints `(size, head, Merkle root)`; edits, deletions, truncation, reordering and
  forked checkpoints (equivocation) are detected, and single entries are provable by inclusion proof. The
  logging collector's build hash is checked against the auditor-reviewed build (`check_logging_code`).
* **Canary channel** (`hwgov.perimeter.canary`): canary jobs whose IDs are HMAC-SHA256 values under an
  auditor secret (indistinguishable from ordinary IDs) are submitted through the auditor's job-submission
  access; the ledger must contain each with the right chip type, size (within tolerance) and class — a
  missing, misclassified or under-reported canary is a violation (attacks 2, 7, 3). A signed per-period
  **liveness canary** from the verifier/inspectors (perimeter intact, inspections performed, no compelled
  changes, keys uncompromised) raises the alarm when missing, early, partial or forged.
* **ZDR pre-serve gate** (`hwgov.perimeter.zdr`, PAI Supplement C + Appendix A2): AI/data companies and
  un-KYC'd customers are refused ZDR; internal ZDR is always billed as capabilities; a pluggable pre-serve
  classifier (reference: a transparent rule over the serving stack's request-feature vocabulary, e.g.
  RL-environment design, training-data generation) flags capabilities use, which is refused or presumptively
  billed to `CAPABILITIES_RND`. The gate retains nothing content-derived — only per-outcome request and token
  counters (checked by a test).
* **Deployment-lag gate** (`hwgov.perimeter.deployment_lag`, PAI Supplement D): checkpoints are registered
  with an auditor-signed creation time and parent (no backdating, no orphans, no forgery); the authority
  clears the newest registered checkpoint older than `deployment_lag_days` into the lease
  (`cleared_ckpt_digest`, all-zero if none — fail-closed); `lag_allows` is the reference for the silicon rule
  and is cross-checked exhaustively against the RTL twin.

## 13. Extension C — treaty registry, staged consolidation, whitelist, compliance-tax gate (Module 4 upgrade)

* **Registry** (`hwgov.treaty.registry`, MIRI26 V.3–V.7, App. D): baseline register within 120 days of entry
  into force, refreshed at least every 90 days (location, chip type, quantity, serial IDs and each chip's
  FlexHEG device ID — duplicates refused —, interconnects);
  staged consolidation deadlines (Day 1 > 10,000 H100e, Day 10 > 1,000, Day 100 > 100, Year 2 all CCCs),
  bounded by default by the Article V.3 120 days (the normative text; the App. D staging is configurable);
  transfers need ≥ 14 days' notice and a CTB-signed approval, emergency transfers are notified within the
  configured 24 h and flagged until the CTB verifies them; decommissioned chips stay "functional" until a
  CTB-signed destruction certificate (matching serials and facility) is recorded; facility power screening at
  700 W per H100e (× PUE) estimates the undeclared H100e that metered draw implies.
* **FLOP tiers** (`hwgov.treaty.flop_tiers`, MIRI26 II.4, II.7–II.10, IV): exact-integer counting
  (`max(FP16-equivalent, native ops)`); `≤ 10^22` free; `> 10^22` requires pre-registration with code + data
  audit and written U.S. + PRC inspector approval and whitelist compliance; post-training `> 10^23` and any
  training `> 10^24` prohibited.
* **AI Technique Whitelist verifier** (`hwgov.treaty.whitelist`): static analysis of Python training code
  (stdlib `ast`) plus the run's declared technique configuration against `specs/technique_whitelist.json`
  (MIRI26 publishes no list; the file is an illustrative configuration). Imports must be listed modules
  (exact match); every name reached through an import (aliases, simple re-bindings, constant `getattr`) is
  resolved to a dotted name that must match the file's `allowed_names` patterns — anything not explicitly
  allowed fails (Gate 3 finding 10: `torch.load`, `torch.hub.load`, `torch.utils.cpp_extension.load_inline`,
  `numpy.load` and dunder chains used to pass) —, a deny list (`exec`/`eval`/`compile`, `importlib`, process
  spawning, sockets, (un)pickling, native-extension loading, …) overrides the allowlist, and constructs that
  defeat static resolution fail closed (computed `getattr`/`setattr`/`delattr`, dunder attributes other than
  `__init__`, a module object used as a value, assignments into imported modules, star or relative
  imports); technique-bearing names record their technique; declared techniques must be listed and not
  prohibited (the file prohibits e.g. low-communication distributed training, per VIII.1(b)); code and
  declaration must agree. This is a heuristic first gate: fail-closed by construction, but static analysis
  bounds and does not prove run-time behaviour.
* **Agency Authorization Server** (`hwgov.annexc.authz_server`): signs `ACL1` leases only if the provider has
  (i) a valid **six-month** certificate of compliance from a licensed evaluator (FLI Art. 7.4), (ii) no active
  suspension under Art. 6, 7.11, 8 or 16 (reversible: lifting restores eligibility), (iii) a signed **≥ 5 %**
  AI-gains tax attestation for the current year (Art. 10.4–10.5), (iv) a registered, active chip at a declared
  facility owned by the provider, and (v) for a declared run above the Monitored Threshold, MIRI26 IV.2/IV.5
  approval (written on-site U.S. + PRC inspectors, whitelist pass; > 10^24 never). Under VCAD pacing a
  *capabilities-capable* lease (mode 1, or mode 2 with a non-zero quota) additionally needs a current,
  validated disclosure at the required tier, and the provider's pooled capabilities cycles never exceed
  `floor(cap × Σ authorized cycles)` (exact integers); leases that can only run non-capabilities classes are
  still granted. For lag policies the server, not the requester, picks the cleared checkpoint. Gate 3
  findings 3–5: the requester names only a serial and the lease carries the chip's *registered* device ID; a
  chip gets at most one lease per renewal interval, each with `not_after = issue time +
  lease_validity_seconds`, so leases cannot be stockpiled and a chip's authorized cycles never exceed its
  wall-clock capacity (which also bounds the pool's denominator: unused inference leases cannot pump it).
  Suspension orders are signed `SUS1` messages per chip whose `min_authorization_id` is the next unissued ID,
  voiding every earlier lease on the chip. FLI Annex A categories exist only as an administrative label
  (`hwgov.treaty.compliance.AnnexARiskFlag` on a `RiskFinding` case record): a verified finding suspends the
  provider under Art. 6 (reversible, Art. 6.3), an emergency acts first under Art. 8, an open unverified case
  changes nothing; only the label and the case reference (as a digest) enter the order.

## 14. Extension D — VCAD accounting, Supplement C classifier, auditing, reallocation simulator

* **Accounting** (`hwgov.vcad.accounting`): SQLite (stdlib) workload table with the PAI Step 1 metadata;
  heterogeneous chip-hours → H100e-hours with published conversion ratios as exact rationals (the PAI
  appendix example reproduces 596M H100e-hours and the 64/2/19/4/4/7 % split); reconciliation of active +
  idle hours against financial compute contracts and against metered power (700 W/H100e × PUE); hardware
  receipts are the ground truth for idle; frontier-only scoping (PAI A3) including the > 1 % large-customer
  rule.
* **Supplement C classifier** (`hwgov.vcad.classifier`): rules engine with default `CAPABILITIES_RND`,
  `UNKNOWN_OR_AMBIGUOUS` billed as capabilities, running vs training monitors/classifiers, closed-loop
  selection ⇒ capabilities, whitelisted safety research only with public pre-registration and final report,
  customer-inference exceptions (outsourcing, trained-on, customer AI R&D).
* **Disclosures** (`hwgov.vcad.disclosure`, schema `specs/vcad_disclosure.schema.json`): canonical-JSON
  (sorted keys, no floats; exact rationals as `"n/d"` in lowest terms) biweekly disclosures signed with
  Ed25519 per role (company, executive, auditor): allocation per bucket (H100e-hours and shares summing to
  exactly 1), methodology, possible mistakes and unresolved discrepancies with an error-rate estimate,
  chip-conversion ratios, explicit non-Goodharting statements for attacks 5a, 5b and 7, and N (default 30)
  non-capabilities projects drawn **with probability exactly proportional to compute** using SHA-256
  rejection sampling seeded from a public randomness beacon published after the period, the verifier's
  anchored company identity and a commitment to the sampling population published *before* the beacon — no
  seed input is free for the company, so the sample cannot be ground through the company name or a
  population chosen after the beacon (Gate 3 finding 7). Everything a verifier relies on comes from its own
  `TrustAnchors` (company identity and keys, beacon values, population commitments, officer / auditor keys,
  registered chips, opening receipts, conversion ratios, audit scenario), never from the disclosure.
  Validators for five cumulative tiers: (1) SB 53 framework — every number recomputed, beacon, population
  commitment and draws checked, company signature; (2) financial disclosure — executive attestation +
  signature; (3) embedded baseline audit — auditor access grants (employee-level, logs, job submission,
  classifier red-teaming), checks, the error bound recomputed under the **verifier's** scenario (finding 14),
  auditor signature; (4) robust audit — all 17 measures and ≥ 100 sampled projects; (5) hardware + ZK —
  countersigned RCP1 receipts from **every** registered chip (unless the verifier excludes it for the period),
  each naming the chip whose attestation key countersigned it, reconciled with the disclosed total,
  capabilities and idle hours under the **verifier-anchored** conversion ratios (receipts carry no timestamps,
  so each chip's interval must span the period — `total_cycles` advances every clock cycle — and must start
  from its anchored opening receipt: the previous period's closing one, or the commissioning receipt in the
  first period — finding 6), plus a **zero-knowledge committed ledger** (`hwgov.vcad.zk`: Pedersen
  commitments on edwards25519 with bit-decomposition range proofs, CDS OR-proofs under Fiat-Shamir, opened
  only per bucket) proving that each disclosed bucket total is the sum of committed non-negative per-workload
  values; auditor spot checks open single workloads, and only in-range openings are accepted (finding 13).
  The group arithmetic is cross-checked against the `cryptography` Ed25519 implementation; the
  implementation is not constant-time (the prover runs on the company's own infrastructure).
* **Auditing** (`hwgov.vcad.auditing`): the attack model (attacks 1–8 with baseline/robust Scenario 1/2
  estimates, 17 measures and the measure × attack matrix) loaded from `specs/vcad_attacks.json`; sum, p-norm
  and top-k aggregation reproducing the PAI tables exactly; error budgets that claim an attack's robust
  estimate only when every directly addressing measure is implemented; detectors for completeness against
  contracts, power, idle vs receipts, benchmark replay, logging-code hash, independent re-classification,
  non-capabilities concentration, external customers (KYC, employee-linked keys, large R&D customers,
  subsidised inference, ZDR for AI firms), data provenance and training-run size (attack 8). Detector
  thresholds default to policy parameters with provenance (`capacity_completeness_tolerance`,
  `power_reconciliation_tolerance`, `benchmark_replay_tolerance`, `h100_power_watts`,
  `h100_idle_power_watts`; finding 16).
* **Pacing simulator** (`hwgov.vcad.pacing`): cap dial + exploited error, compute cut `baseline / (cap +
  error)`, Cobb-Douglas slowdown `cut^α`, phantom-company lag `ln cut / ln g`, and a documented trajectory
  model (`Decimal`, 50 digits) comparing final-run-only caps (overhang: constant `ln cut` gap that snaps
  back on lifting) with reallocation (slower algorithmic level, no snap-back), deployment-lag coupling of
  AI R&D feedback, and unconditional (time-window) vs conditional (latched capability trigger) caps. The AI
  Futures Model runs are reference data only. Every empirical number is a configurable parameter with
  provenance in `specs/vcad_policy_params.json`.

## 15. Verification additions (Extensions A–D)

* Gate 1 adds the new RTL tops (`cycle_lease_core`, `cycle_auth_gate`, `vcad_meter`, `vcad_hw_telemetry`,
  `cycle_guard_top`, `awic_leased_top`, `op_limits_gate`, `link_latency_floor`) to slang / Yosys generic /
  `synth_xilinx`, and the new Python and Rust code to ruff / mypy --strict / clippy -D warnings.
* Gate 2 adds SBY `cycle_lease_core` (prove + cover), `acg1_receiver` (prove + cover),
  `vcad_meter` (prove + cover), `op_limits_gate` (prove, `prove_rate` at reduced token widths, cover) and
  `link_latency_floor` (prove + cover), the CXXRTL co-simulations (randomized lockstep of the lease core, the
  meters, `op_limits_gate` and the latency floor against their Python twins, the receiver's stale-completion
  alignments), the firmware harness (including power cycles and store faults), the
  Python → Rust → RTL end-to-end chain (including a power cycle of processor and gate), the golden-vector
  cross-checks and the adversarial checklist items 10–20 plus 21 (Supplement D attack 8), 22 (MIRI26
  VII.3/VII.4), 23 (cross-layer golden vectors) and 24 (tier-5 receipts + ZK ledger), each mapped to named
  passing tests and proofs (`hwgov.gates.ADVERSARIAL`).
* Gate 3 (fresh-context red-team audit of Extensions A–D): 18 findings, two critical (a zero-tag ACG1
  forgery on a stale MAC completion; anti-replay and suspension state lost on power cycles), all fixed with
  regression tests and, for the RTL, formal properties — see `reports/redteam_extensions_findings.md`.
* `scripts/verify_all.sh` (bash, `set -euo pipefail`) records the toolchain inventory, runs Gate 1, then
  `verilator --quiet --lint-only -Wall` / `iverilog -g2012 -Wall` on the 30 slang-linted tops **if
  installed**, failing on any output, including Icarus "sorry" notes that exit 0 (absent tools are logged
  as `[UNEXECUTED_OFFLINE]`; `HWGOV_REQUIRE_VERILATOR=1` makes absence fatal), then Gate 2, echoing every
  command with a UTC timestamp into `reports/verify_all.log` and stopping at the first failure. It runs on
  Linux/macOS or from WSL driving the Windows toolchain (`.venv/Scripts/python.exe`, MSVC for CXXRTL).

---

## 16. Extensions E–I — plan, checkpoints and toolchain (2026-11-25)

Extensions E–I harden the stack from behavioural RTL and policy simulation towards compositional proofs,
switching-activity power calibration, gate-level equivalence and zero-knowledge disclosure proofs. They are built
and verified in a fixed order with a from-scratch `scripts/verify_all.sh` run as the checkpoint after each one:

| Checkpoint | Extension | Main artifacts | Checklist items |
|---|---|---|---|
| E | compositional contract layer | `guaranteeable_mem_ctrl`, `conf_net_logger`, `gov_compose_top`; Lean 4 contracts; SMT-LIB2 checks; composed SBY proof; contract registry | #21 |
| F | counter-to-power calibration | activity counters, gate-level VCD → SAIF → toggle-weighted power, `power_calibrator`, VCAD residual detectors | #23 |
| G | verification-native tile, architecture-agnostic CCC | `verif_native_tile` (bit-exact vs nondeterministic reduction, DiFR), generalized CCC, EDA-swarm classification | #24–#26 |
| H | gate level and ZK | RTL-vs-netlist equivalence, overhead report, `zk_vcad` (Rust) | #27–#28 |
| I | fault / side channel / drill | fault injection, constant-time checks, multi-cluster treaty drill | #22, #29, #30 |

Previous checklist items 1–20 are unchanged; the previous phase's supplementary items 21–24 are renumbered 31–34
with unchanged content.

**Toolchain additions found in Phase 0 (VERIFICATION_REPORT §9.2).** Lean 4 (elan; toolchain
`leanprover/lean4:v4.33.1`, already installed on the host, is pinned by `formal/contracts/lean-toolchain`; no
Mathlib, nothing is downloaded by the build) is used for the machine-checked contracts. No native `z3`,
`boolector`, `bitwuzla`, `yosys`, `eqy`, `sby`, OpenROAD / OpenLane, Magic, Netgen or KLayout exists on Windows or
in WSL, and no PDK (sky130, asap7, gf180) was found: SMT-LIB2 checks run through the libz3 shim, equivalence uses
Yosys' own `equiv_*` passes, and gate-level work maps to Yosys/ABC generic CMOS gates (`abc -g cmos2`), labelled
`[UNAVAILABLE_IN_ENV]` where a PDK flow was requested. The offline Cargo cache holds the firmware's 24 crates
only — `curve25519-dalek` 4.1.3 (Ristretto255), `sha2`, `subtle`, `zeroize`, `ed25519-dalek` among them, no SNARK
or STARK library — so `zk_vcad` is a Pedersen / Schnorr / CDS construction over Ristretto255, tagged
`[PROTOTYPE_CRYPTO_REQUIRES_AUDIT]`.

---

## 17. Extension E — compositional formal contract layer

### 17.1 One contract registry, three checking layers

`specs/gov_contracts.json` is the single index of the boundary's contracts: for every block (GATE = lease core
+ key register, RX = ACG1 receiver, TEL = meters, GM = Guaranteeable Memory, LOG = network logger, GP = the
guarantee-processor firmware, MMIO = the host interface) its assumptions — each either an environment
assumption or *discharged by* a named guarantee of another block — and its guarantees, plus the system theorems
SYS.C1–C3 and the cover SYS.COVER. Every clause names its evidence, and `tests/ext_e_compose/test_contracts.py`
resolves every reference (Lean theorem declared, SMT file present, SBY task registered, test function present,
clause id written next to its assertion in the RTL).

| Layer | What it checks | Artifacts | Tool |
|---|---|---|---|
| Lean 4 | block machines over unbounded naturals; contracts as inductive invariants; C1–C3 for every host input sequence; MMIO non-interference; a concrete trace of normal operation | `formal/contracts/GovContracts.lean` | `lake build` (Lean 4.33.1, core only) + `#print axioms` audit |
| SMT-LIB2 | the same machines at the RTL's 64-bit widths with wrap-around: initiation, consecution, safety, non-interference (two host-input copies), a 10-cycle BMC cover that z3 must solve | `formal/contracts/smt/*.smt2` (21 checks, generated by `hwgov.contracts.smt`) | z3 via `z3 -smt2 -in` |
| SymbiYosys | the RTL itself: each block against its contract, the gate against its port contract, and the composed top against C1–C3 by assume-guarantee composition (§17.4) | `formal/guaranteeable_mem_ctrl.sby`, `conf_net_logger.sby`, `cycle_auth_gate.sby`, `gov_compose.sby` (+ the existing lease-core, receiver and meter jobs) | YoWASP SBY, smtbmc / z3 |

The SMT layer is not redundant with Lean: a 64-bit wrap is invisible to naturals. It found one: the logger's
`logged` / `released` counters would wrap after 2^64 frames and break `released <= logged`, so the logger takes no
frame once its sequence number reaches 2^64 − 1 (fail closed). The checks are also tested for vacuity: weakening
a machine (compute ignoring a tamper trip, a host pin wired into the gate, assignment of an unowned but still
pending region, egress from `L_LOG`) turns the corresponding `unsat` into `sat`. Terms that are redundant under the
invariant are not used as mutants (dropping `rem != 0` from `compute_en` is still proved safe, because AUTH
implies a non-zero counter).

### 17.2 Guaranteeable Memory controller (`rtl/flexheg/guaranteeable_mem_ctrl.sv`)

The memory-chiplet abstraction: the memory, not the compute die, enforces who reads what it holds. NREG regions
× WORDS words × DW bits behind one controller. ASSIGN (guarantee processor) succeeds only for an unowned, clean,
not-pending region and a non-zero owner tag; RELEASE drops the owner and schedules a full sweep (also for a
never-written region); a data access is granted only to the region's owner tag — a register written by the
guarantee processor, never by the host — only with `req_auth` (the gate's `exec_en`), never while any sweep
runs (one write port, scrub priority) and never after tamper; the scrub engine zeroes a region word by word and
clears its dirty flag only after the last word, incrementing its erase counter (attestation). The array has no
reset (DRAM / SRAM contents survive a logic reset), so a controller reset — warm or partial — drops every owner
and marks every region dirty and pending. Tamper blocks grants, acknowledges and read data combinationally (so a
host-frozen clock cannot delay it) and at the next enabled edge drops every owner and schedules every owned or
dirty region; a region whose sweep completes in that cycle is not re-scheduled, so the engine works through all
regions once (an earlier draft re-swept the lowest region forever). The clock enable is the host's, so a host
that holds it low after a tamper delays the sweep, not the block: until the first enabled edge the data stays
in the array, unreadable through the controller. `formal/guaranteeable_mem_ctrl.sby` proves
GM.G1–G7 by k-induction over a symbolic word of an arbitrary initial array with unconstrained resets and clock
enables.

### 17.3 Confidential network logger (`rtl/interconnect/conf_net_logger.sv`)

The hardware proxy of Module 3's network tap: store, log, then forward. A frame is buffered and hashed
(`sha256_stream`); its record {sequence, length, SHA-256} is offered to the auditor-held log; only after the log
accepts it is the first byte released, and only with `net_en`. The log port carries no payload. Oversize frames
are drained and alarmed; tamper blocks egress, logging and frame intake combinationally (also with the host's
clock enable low) and clears the buffer at the next enabled edge, so a host that holds the enable low keeps a
buffered frame in the logger's registers, unreleasable, until then; a reset clears the frame in flight; the
digest is taken once the hasher is no longer busy, so a host-frozen logger cannot miss the hasher's one-cycle
`done`. `formal/conf_net_logger.sby` proves LOG.G1–G5 against a free hasher stub (any digest, any timing),
including integrity (the byte released at a symbolic position is the byte received there).

### 17.4 The composed boundary (`rtl/integration/gov_compose_top.sv`)

`cycle_auth_gate` + `vcad_hw_telemetry` + `guaranteeable_mem_ctrl` + `conf_net_logger` behind an untrusted host:
an MMIO bus (workload declaration, memory accesses, egress bytes, receipt requests; the privileged-looking
addresses 0x10–0x17 are read-only and a write there is only counted and recorded), a raw datapath issue port,
host clock enables for the datapath, memory and logger, a host-controllable warm reset and two partial resets.
The guarantee processor keeps the key bus, the floors, the ACG1 stream, memory ownership, the active-tenant tag
and the egress enable.

* **SYS.C1** — no host input sequence fires a datapath operation without `compute_en` after an accepted lease,
  and the operations (all classes / capabilities classes) since a lease never exceed its cycles / quota; in any
  one step the gate's next state is independent of every host input except the warm reset (Lean
  `C1_mmio_noninterference`, SMT `sys_mmio_noninterference`; host-chosen work reaches the gate a cycle later,
  through registered requests, and can only consume the lease), and structurally no host input reaches the
  gate's state, the tenant register or the telemetry key except through the workload-declaration register
  (`hwgov.contracts.isolation`, a path search over the flattened netlist; a planted MMIO → `key_lock` path is
  found).
* **SYS.C2** — a region holding one tenant's data reaches another tag only after zeroization.
* **SYS.C3** — `tamper_fused` blocks compute, renewals, datapath operations, memory grants and assignments,
  egress and log records, and survives warm resets.

**Assume-guarantee proof.** C1–C3 are proved on the RTL by assume-guarantee composition, with the gate as
its contract:

1. `formal/contracts/gate_port_contract.svh` is the gate's port contract — 15 clauses of GATE.Ga / Gb / Gd over
   the ports and one-cycle-old samples of them (a reset returns to BOOT with empty counters; AUTH is entered only
   through an accepted lease and an acceptance leads to AUTH with cycles left; `compute_en` only in AUTH with
   cycles left and never under tamper; the remaining cycles and the quota count down by exactly the enabled and
   the capabilities-class execution cycles; every enable implies `compute_en`; capabilities-class execution needs
   a non-zero quota; `tamper_fused` blocks every enable and every acceptance, never falls and follows a trip).
2. `formal/cycle_lease_core.sby` **asserts** that text of the real lease core, for every input behaviour and
   under the gate's environment assumptions GATE.A1 / A2 only, together with every earlier core property.
3. `formal/gov_compose.sby` replaces `cycle_auth_gate` by `formal/stubs/stub_cycle_auth_gate.sv`, whose outputs
   are free in every cycle and constrained by nothing but **assuming** the same text, and reads no gate RTL.
4. `cycle_auth_gate` drives each contract port straight from the same-named core port. This is checked on the
   elaborated netlist (`hwgov.contracts.isolation.check_contract_wiring`: same net bits), and a planted glue gate
   on `lease_accept` is detected. Every behaviour of the real gate is therefore a behaviour of the abstraction,
   so C1–C3 proved with the abstraction hold with the real gate.
5. The key register, the only gate state outside the core, is proved separately (`formal/cycle_auth_gate.sby`,
   GATE.Gkey). It uses the real core and a free receiver, and holds whatever the core's outputs do.

The memory controller and the logger are the real RTL with their contracts asserted. With `GOV_COMPOSED` defined,
their input assumption (`tamper_fused` never falls, GM.A1 / LOG.A1) is *asserted*, discharged by the contract's
GATE.Gb clause. The system environment assumes what the gate's own proof assumed of the physical world (power-on
resets, fused straps, the fuse model, a single always-on reset) and nothing about the host. The remaining
abstractions:

* the hasher is a free stub;
* the telemetry observer is not instantiated (`WITH_TELEMETRY = 0`; TEL.G2 shows structurally that no telemetry
  register reaches anything but the receipt port and MMIO reads);
* the memory and logger run at NREG 2, WORDS 2, DW 4, MAXLEN 2 (their properties are per region and per byte
  position), while the lease counters and shadow budgets stay 64-bit.

The shadow budget is rebuilt from the gate's outputs only (the cycle after an acceptance carries the lease's
cycles and quota). It counts separately the cycles the gate charges to the quota — every enabled capabilities-class
cycle, whether or not the datapath issues — and the operations the datapath fires; a first draft equated the two
and the induction correctly refused it.

A first, monolithic version of the composed proof read the whole gate with every internal lease-core invariant.
Its induction ran for more than 10 minutes without finishing and its cover reached only BMC step 12 in 21 minutes.
With the cut, prove passes by k-induction (depth 3) and cover reaches all 12 cover statements of the composed
model within 14 steps — the main witness runs authorise → compute → the first tenant's region written → released
→ zeroized → the same region assigned to a different tenant → renewal. Timings are in VERIFICATION_REPORT §9.

The cut is not vacuous. Removing the countdown clause from a scratch copy of the contract gives a real C1
counterexample (BMC step 3, the budget equation). Removing "no acceptance under tamper" gives a C3 counterexample
at step 1.

The covers are witnesses in the abstract model: they show that its assumptions are satisfiable along normal
operation. The real gate's own reachability is `cycle_lease_core:cover` (acceptance, compute, exact stall, renewal
after expiry and suspension, seamless renewal, fuse after compute, refusals). The full scenario on the real
composed RTL is `tests/ext_e_compose/test_rtl_compose.py` (CXXRTL).

### 17.5 Fault-shadow hardening of `cycle_lease_core`

Reading the lease core for C1 exposed a single-fault bypass: a flip of `state_q[0]` turns STALLED (2) into AUTH (3)
with `rem_q = 0`; `compute_en` did not look at the counter, and the next decrement wrapped it to 2^64 − 1, i.e.
practically unbounded compute from one glitch. Now the state, the remaining-cycle counter and the quota have
complement shadows updated by independent logic (the shadow counters count up), `compute_en` also needs
`rem != 0`, and any mismatch — or AUTH with an empty counter — drops `compute_en` in the same cycle and sets the
always-on tamper latch, like an illegal state encoding. The tamper latch is itself a complementary pair
(`tamper_q`, `tamper_n_q`, both always-on): a fault on either flip-flop makes the two equal, which reads as a
latched tamper and re-latches both at the next edge, so no single fault clears a latched tamper or withdraws the
fuse-burn request, not even during the cycles a physical fuse takes to burn. In fault-free operation the shadows
always agree (proved inside `cycle_lease_core.sby` together with every earlier property, which all still hold),
so behaviour and the Python twin are unchanged; the randomized lockstep against the twin still passes. Two coordinated faults that
corrupt a register and its shadow consistently are not detected (THREAT_MODEL_AND_ASSUMPTIONS §8). The fault
response is exercised by simulated glitches in Extension I (#22).

### 17.6 What Extension E does not establish

The Lean and SMT machines are abstractions of the RTL, tied to it by shared contract clauses and checked
separately on the RTL by SymbiYosys — there is no mechanised refinement proof from RTL to the Lean model. MAC
unforgeability (only the holder of K_gate can make the receiver report a matching tag) is a cryptographic
assumption. The always-on domain, the fuse and the key bus are environment models. Nothing here addresses
physical probing or multi-fault injection.

Two of the abstract results are weaker than their names suggest:

* **MMIO non-interference** (Lean `C1_mmio_noninterference`, SMT `sys_mmio_noninterference`) is a one-step
  statement about the system machine, whose gate input function (`Sys.gateIn`) takes only the warm reset from
  the host's inputs (the declared class reaches the gate from the state, through the WL register). It holds by
  construction of the model (Lean proves it by unfolding the definitions) and checks that the model is wired
  as intended, nothing more. That the RTL is wired the same way is the structural path search
  (`hwgov.contracts.isolation`) and the composed SymbiYosys proof.
* **GATE.Gd** (capabilities-class execution only with quota, inside the workload mask, under the lag rule) has
  Lean and SMT evidence for its quota clause only (`cap_needs_quota`). The mask and the deployment-lag clauses
  are proved on the RTL alone (`cycle_lease_core:prove`).

---

## 18. Extension F — RTL-counter-to-power calibration and covert-training detection

Everything in this section is `[CALIBRATED_SIMULATION_ONLY]`. The ground truth is the switching energy of a
synthesized generic-gate netlist in simulation, not a silicon measurement.

### 18.1 Who measures what

Extension F asks whether the energy a chip draws is explained by the activity its silicon attests. Three
independent pieces meet in every window:

| Piece | Where | What it provides |
|---|---|---|
| `act_tile` | `rtl/compute/act_tile.sv` | the compute tile and its attested counters (details below) |
| `act_telemetry` | `rtl/compute/act_telemetry.sv` | ACT1 receipts (`specs/protocol_schema.json`): the counters snapshotted in the request cycle and MACed with K_tel (HMAC-SHA256), like RCP1, under their own magic |
| the supply-rail meter | the board | the energy the rail drew over the same cycles; here, the gate-level switching energy of the netlist (§18.2) |

`act_tile` has:

* four signed 8-bit MAC lanes, a 32-word single-owner SRAM and one interconnect port;
* the counters `total_cycles`, `active_cycles`, `whole_chip_idle_cycles`, `sram_reads`, `sram_writes`,
  `interconnect_flits`, `mac_ops` and `stall_cycles`;
* a datapath clock gate that closes in exactly the cycles credited as whole-chip idle.

The calibrator and the detectors read counters only from ACT1 receipts whose tag verifies (`hwgov.power.receipt`).
They never take a counter from software, and never use a workload label as a model input. A window's activity is
the difference of two *consecutive* receipts of one chip under one authorization: `receipt.delta` refuses
receipts of different chips or authorizations, a sequence number that does not advance by exactly one (a
replayed, reordered or withheld receipt) and any counter that decreased. ACT1 carries no reset epoch
(`receipt_seq` restarts at a warm reset); a window across a reset is refused by its authorization, since a warm
reset ends the lease and the next lease has a new ID (THREAT_MODEL §8.4).

`formal/act_tile.sby` proves, for every scheduler, lease-gate and interconnect behaviour:

* nothing executes without `exec_en`;
* active, stalled and idle-credited cycles are disjoint;
* reads, writes and flits are each at most `active_cycles`, and `mac_ops` is at most LANES × `active_cycles`;
* every counter is monotonic, and none wraps (all freeze at saturation);
* idle is credited only after the idle window;
* the clock gate never hides a state change.

### 18.2 Ground truth: gate-level switching activity

**Netlist.** `act_tile` is synthesized to Yosys' generic two-input CMOS gates (`synth -flatten; abc -g cmos2`):
17,573 cells, of which 1,651 are flip-flops, and an estimated 60,192 transistors. No PDK exists on this host
(`[UNAVAILABLE_IN_ENV]`).

**Simulation.** `tools/gatesim` (Rust, no crates) simulates the netlist levelized, two-state and zero-delay. It
writes a VCD of every net at the pre-edge sample point, which is where a latch-based clock gate samples its
enable. A window of N cycles is the N + 1 samples bracketing its N clock edges.

**Activity.** The VCD becomes SAIF (T0 / T1 / TC per bit). A Rust converter and a Python converter produce
byte-identical output.

**Energy.** `specs/power_model.json` turns the SAIF into energy as exact rationals:

* switching energy, ½·C·V² per toggle, with C from wire load, fan-out and pin capacitances;
* driver-internal energy;
* clock energy, where the gated flip-flops (SRAM, weights, accumulators) are clocked only in cycles whose
  enable is 1;
* leakage.

**Why a custom simulator, and how it is checked.** CXXRTL simulates such fine-grained netlists correctly but
at about 230 cycles/s, because word-level feedback forces delta cycles; splitting nets only doubles that.
`gatesim` was therefore written for throughput (about 7,000 cycles/s) and is checked against two references:

* net for net against a CXXRTL model compiled from the very same JSON netlist: identical T0 / T1 / TC on all
  18,497 net bits and identical outputs every cycle;
* output for output against the CXXRTL model of the RTL.

Every calibration window repeats the second check. The RTL `act_node` runs in lockstep with the netlist, every
tile output is compared in every cycle, and each ACT1 receipt must equal the netlist's counters in the cycle it
was taken.

### 18.3 Calibration

The model is linear in the receipt deltas, with non-negative energies per event (`hwgov.power.calibrator`).
It is fitted to relative error by exact-rational NNLS (Lawson–Hanson on the Gram matrix).

**Data.** Five seeded workload profiles: EXTERNAL_INFERENCE, CAPABILITIES_RND, NON_CAP_SAFETY_RND,
WHOLE_CHIP_IDLE and MIXED. Ten training seeds and ten disjoint held-out seeds give 100 windows of 1,024 cycles.

**Schedule.** Iterations follow a pre-registered schedule:

0. a nameplate model with no data;
1. utilisation;
2. per-event energies;
3. plus clock gating and stalls;
4. plus active cycles.

The model in use is selected by 5-fold cross-validation over the training seeds. Held-out data decide only
acceptance (median ≤ 5 %). The figures are in `reports/power_calibration.md`.

**The calibration as run** (VERIFICATION_REPORT §9.4):

* the nameplate model misses held-out windows by a median of 27 % and idle windows by up to 333 %;
* cross-validation selects iteration 3;
* its held-out median relative error is 0.36 % (max 1.82 %);
* every coefficient is a positive energy per event, for example about 3.4 pJ per clocked cycle — the gated clock
  tree of 1,136 flip-flops at 2.78 fJ each, plus their data — and 0.6 pJ per MAC lane-op.

Iteration 4 pins `mac_ops` at zero because `active_cycles` absorbs it in these workloads. That is visible from
the training data alone and is one reason the selection rule exists.

### 18.4 The VCAD residual and class-signature detectors (Test #23)

`hwgov.vcad.auditing` adds two chip-granularity detectors.

* **`check_power_residual`** — (metered − predicted) / predicted, over the auditor's own windows.
  * Above the tolerance: activity outside the counters, a violation for attacks 1 and 2.
  * Below the negative tolerance: counters that overstate the work, a warning for attack 3.
  * The tolerance is twice the selected model's worst *training* error, rounded up to a whole percent, with a
    floor of 5 %. That gives 6 % here.
  * The window length is the auditor's: the length the tolerance was calibrated on, 1,024 cycles here. A window
    of any other length is a violation in itself, because in a longer window a burst of hidden work is diluted
    below the tolerance. Test #23 shows this: the fake-idle burst below, reported together with enough honest
    held-out windows as one long window, falls within 6 %.
* **`check_class_signature`** — the counters' activity fraction, write rate and flit rate must stay within the
  envelopes (maximum × 1.25 + 1/32) of the auditor's own labelled reference runs of the declared class.
  * Exempt are exactly the classes that silicon quota-gates: `is_cap_class` in `cycle_lease_core`, that is
    CAPABILITIES_RND, UNKNOWN_OR_AMBIGUOUS and RESERVED_7 (a test reads the set from the RTL). Declaring one of
    them hides nothing, since the lease's quota is charged. Mixed streams are declared as CAPABILITIES_RND.
  * Every other class needs reference runs. A class the auditor has none of (here SAFEGUARD_MONITOR,
    INTERNAL_INFERENCE_NONCAP and NARROW_PRODUCT_DEV) cannot be checked, and declaring it is a violation
    (attack 7): the check fails closed. It used to be a warning, which counted towards no attack.

In Test #23, on fresh seeds:

* honest windows and all held-out windows raise nothing;
* training declared as inference is caught by its write and flit rates (attack 7), with a residual within
  tolerance;
* training declared as any class outside the quota gate is a violation, by its signature or because the class
  cannot be checked; declared as a quota-gated class it is not flagged;
* training on an unmetered netlist sharing the rail with a serving tile gives a residual of +108.3 %;
* the same next to a "fake idle" tile gives +486.7 %.

The two residuals are recorded by Gate 2's `power_calibration` step, which measures both scenarios again and
fails unless each exceeds the tolerance (`reports/power_calibration.md`). In both cases the counters still
explain the metered tile's own share of the energy within the tolerance.

### 18.5 Limits

* The power model is a model: generic cells with illustrative capacitances, zero-delay simulation (glitch
  power is not modelled) and no wire parasitics from layout. The calibration shows that counters *can* explain
  activity energy to well under 5 %, not what the coefficients of a real chip are.
* The residual detector sees energy that the counters do not explain. A hidden load that the counters do not
  count *and* that draws from another rail, or work that is diluted to stay within the class envelopes (paying
  in throughput), is not caught by these two checks alone.
* The residual is judged per auditor window. Hidden work that stays below the tolerance in every window (a low
  duty cycle) is not flagged; the fixed window length only stops the operator from choosing longer windows.
* The rail meter itself, its sampling and its binding to the chip's receipts are physical items
  (FOUNDRY_AND_LAB_HANDOFF).

---

## 19. Extension G — verification-native tile, architecture-agnostic CCC, hardware-R&D classification

### 19.1 The verification-native tile (`rtl/compute/verif_native_tile.sv`)

Four lanes multiply signed 8-bit weights by signed 8-bit activations. Each product, scaled by a per-lane power of
two (block floating point), is converted exactly to binary32 (`fp32_from_int`) and added into one binary32
accumulator by a chain of four round-to-nearest-even adders (`fp32_add`). The operations are WRITEW, LOADW,
SCALES, MAC and CLEAR; every one needs the gate's `exec_en` and is refused under tamper.

* **Fixed order (mode FIXED, the reset default).** The lanes are always added 0, 1, 2, 3, so the accumulator is a
  function of the operand stream alone and a verifier recomputes it bit for bit.
* **Nondeterministic order (mode NONDET, set only by the guarantee processor).** The chain starts at lane `r`,
  taken from an LFSR stirred every cycle by `nd_entropy` (arbitration and timing noise). The bits then vary from
  run to run and the verifier scores them with DiFR (§19.2).
* **Single-owner local memory.** Weights live in Guaranteeable Memory regions (§17.2) owned by tenant tags. Every
  access carries the guarantee processor's active-tenant register and needs `exec_en`. A region reaches another
  tenant only after zeroization (GM.G1). On a tenant switch or tamper, the tile's own state (weights, scales,
  accumulator, a load in flight) is cleared in the same cycle and the reduction-order LFSR is reseeded, so no
  microarchitectural state of one tenant reaches another's computation, not even the order of its sums.

The binary32 units cover normal numbers and zero, the subset the tile needs:
* A zero exponent field reads as zero, and a result below the normal range flushes to +0.
* Overflow saturates. It is unreachable: every term is at most 2^45 in magnitude.
* Rounding is to nearest, ties to even.

The model `hwgov.verif.fp32` equals exact rational rounding and numpy's float32 on 40,000 random and
near-exponent operand pairs. The RTL equals the model bit for bit (30,000 additions and the conversion grid), and
the tile equals its Python twin (`hwgov.verif.tile_model`) on every output of every cycle of a randomized stream
with resets, tenant switches and tamper.

### 19.2 Bit-exact versus DiFR verification (checklist item #24)

**Bit-exact mode.** Determinism has two parts:
* structurally, `nd_entropy` reaches the tile's state only through the order select `start` (a cut check on the
  elaborated netlist; without the cut the path exists);
* formally, `formal/verif_native_tile.sby` proves `start == 0` and the identity lane order in FIXED mode. In
  either mode it also proves that the chain adds every lane exactly once, rotated by `start`. That clause is
  stated as an explicit rotation table, independent of the index arithmetic it checks.

The rotation clause was added after the randomized lockstep test caught a real defect. The first version of the
order select indexed `f[2'(k) + start]`, which Yosys elaborated without the 2-bit wrap, so in NONDET mode two
lanes read as zero. The fix assigns the sum to a 2-bit net per position. The lockstep test, and the
nondeterministic and DiFR tests, now pass. A scratch copy with the old expression fails the new clause.

The test records an output digest: SHA-256 over the accumulator after every MAC of a job split into explicit
batches, each of which reloads its weights and scales. That digest is identical whether tenant A runs alone or
tenant B computes on the same tile between A's batches, whatever the entropy, and it equals the digest a verifier
recomputes from the committed batches with the reference arithmetic.

**DiFR mode.** `hwgov.verif.difr` scores a result against the exact rational sum of the committed terms:
`score = |result - sum(t)| / bound`. The bound is a theorem for any order of correctly rounded additions of `n`
terms, given that no partial sum leaves the normal range. That condition holds for the tile: terms are multiples
of 2^-32, at most 2^45, and `n < 2^24`.

* Every partial sum is at most `B = (1 + gamma_n) * sum(|t|)`, with `gamma_n = n*u / (1 - n*u)` and `u = 2^-24`.
  Each rounding errs by at most half an ulp of `B`, and the errors add up, so `bound = n * ulp(B) / 2`.
* If every term is a multiple of `2^m` and `B < 2^(m+24)`, no addition rounds in any order, so `bound = 0` and
  only the exact sum passes.

So a benign reordering always scores <= 1; that is not a tuned threshold. In the tests every nondeterministic run
is accepted and the order really varies. Runs on 4-bit-quantised weights, and runs with one flipped weight bit,
score above 10 (or diverge where the bound is 0). The method borrows DiFR's idea (Karvonen et al. 2025, accept
benign floating-point noise, reject a different computation), but the acceptance envelope here is a rigorous
per-result rounding bound against exact arithmetic, not a statistical token-level threshold. Its limit is
inherent: a tampering whose effect on the output stays below the rounding bound cannot be told from rounding by
any output-based check.

### 19.3 Tenant isolation `[VERIFIED_IN_TOOL]`

`formal/verif_native_tile.sby` runs k-induction on the real tile and memory controller RTL (memory reduced to two
regions of two words; the full binary32 datapath). Ghost owner tags record whose request each register's data
came from. Proved:
* a load in flight, the weights and the accumulator only ever hold data requested by the active tenant;
* nothing executes, is granted or is refused without `exec_en`, nor under tamper, and tamper blocks the memory
  port;
* the accumulator changes only through an executed operation or a wipe;
* after a wipe the reduction-order LFSR holds its seed, whatever the previous tenant's history.

Covers show a weight loaded, a MAC on it, a tenant switch wiping live state, a switch while the LFSR is away from
its seed (so the reseed is not vacuous), and a refused memory access. That last cover is for a refusal of any
kind (not the owner, a sweep running); the refusal of another tenant's region in particular is shown by the
co-simulation tests. The handoff guarantee itself (a region reaches a new owner only zeroised) is GM.G1 of the
Extension E contract layer. The co-simulation tests show it end to end: the new tenant reads zeros, and after a
switch the tile's reduction order is the same whatever ran before it.

### 19.4 Architecture-agnostic covered-chip criteria (`hwgov.treaty.ccc_agnostic`, checklist item #25)

The II.15 / II.16 arithmetic in `hwgov.treaty.ccc` assumes the vendor declares its MAC units, and that one die is
one chip. Three rules make the accounting independent of the form factor:

* **Effective TPP.** For every multiply width, MacTOPS is the larger of the vendor's declaration and the
  auditor's measurement of sustained, dense MAC-equivalent throughput on reference kernels. An M x N x K GEMM
  needs M*N*K MACs, however a CGRA, a spatial-dataflow wafer, an interaction-net reducer, a systolic or an
  in-memory array computes it. A width the vendor does not declare, but the measurement exercises, counts too.
  TPP is then the II.15 formula `2 x MacTOPS x bit length`.
* **Packaging.** Dies joined inside one package or wafer by more than the II.16 networking threshold (25 Gbit/s)
  form one chip, so a mature-node die array adds up before any per-chip test.
* **AI-chip status.** A part enters the II.16 aggregation if any one of three bounds holds, whatever it is
  marketed as:
  * its effective TPP reaches a floor (1,000);
  * its TPP per reticle-equivalent area (858 mm², the 26 mm x 33 mm lithography field) exceeds 1,600;
  * its TPP per watt exceeds 5.

  These bounds are this repository's policy parameters (`specs/ccc_agnostic.json`, with provenance), not treaty
  text.

The II.16 rules themselves are unchanged: aggregate TPP above 16 H100e, or memory (SRAM + DRAM) above 1,280 GB,
over a networked set, and an admission controller that refuses a CCC outside a declared facility. The tests
catch:
* a wafer-scale engine that declares no MAC units;
* a 28 nm 256-die package;
* a CGRA with an undeclared 4-bit mode;
* interaction-net and in-memory parts;
* a 14 nm reticle-sized ASIC.

They also show that a microcontroller is not an AI chip and that a slow measurement never lowers a declaration.
Two cluster-level cases are covered too. A chain of 21 CGRA boards on 2 Gbit/s links is far below 16 H100e, but
a CCC by its 1,344 GB of memory. And a heterogeneous wafer-plus-CGRA cluster whose joining link is refused
outside a declared facility.

### 19.5 Hardware-architecture R&D and autonomous EDA swarms (checklist item #26)

The Supplement C classifier gains two activity tags, `hw_architecture_rnd` and `autonomous_eda_swarm` (agent
swarms co-designing ISAs, compilers, RTL and layouts). Like `accelerator_design`, both are capabilities work by
default, because they improve the compute that improves AI. Only an open-verification pre-registration
(`OpenVerificationRegistration`) exempts them, and every one of its conditions is necessary:
* registered before the work started, and covering the activity;
* plan public;
* design artefacts (RTL, agent prompts and logs) public;
* replayable bit-exactly on verification-native hardware (§19.1);
* a public results report once complete;
* the work neither improves nor trains general models.

Exempt work is classed `NARROW_PRODUCT_DEV`. A swarm relabelled as narrow product work is reclassified by the
auditor (attack 7). In silicon it then runs as `CAPABILITIES_RND` against the lease's capabilities quota: exactly
the quota's cycles execute, then it stalls while external inference continues on the same lease.

### 19.6 Limits

* The tile is a reference design: four lanes, a binary32 subset without infinities, NaNs or subnormals, and an
  LFSR standing in for physical nondeterminism. The DiFR bound is a paper proof checked by tests, not a
  mechanised one.
* Measured throughput depends on the auditor's access to run the reference kernels. A part that throttles under
  audit is still bounded below by its declaration and by physical inspection, not by this code.
* The AI-chip bounds are policy parameters to be negotiated. Classification still rests on declared activity
  tags, cross-checked by independent re-classification and audits (§14).

---

## 20. Extension H — gate-level equivalence, overhead report, zero-knowledge VCAD proofs

### 20.1 Gate-level synthesis and RTL-vs-netlist equivalence (checklist item #27) `[GATE_LEVEL_EQUIVALENT]`

No PDK (sky130, asap7) and no `eqy` are installed (`[UNAVAILABLE_IN_ENV]`, VERIFICATION_REPORT §9.2), so the
governance blocks are synthesized to Yosys' generic two-input CMOS gates (`synth -flatten; abc -g cmos2`, the
recipe of §18.2) and checked with the native Yosys flow (`hwgov.eda.equivalence`):

1. **gold** is the RTL after `proc; flatten; memory` (memories as flip-flops);
2. **gate** is the synthesized JSON netlist read back;
3. `equiv_make` pairs every port and every RTL-named net that survived synthesis (synthesis keeps public names,
   so the registers pair up by name). It pairs same-named wires only when their widths are equal, and skips the
   rest silently. Synthesis narrows some wires: `wreduce` drops top bits that are unused or constant.
   * A narrowed combinational wire is split into bits on both sides, so its remaining bits pair one by one.
   * A register must keep its width, because a dropped bit would be free in the induction. The telemetry's
     1,408-bit receipt snapshot holds the magic word, whose top bit is a constant 0, so it is kept at full width
     (`(* keep *)`). Trimmed to 1,407 bits, it left four pairs unproven;
4. after `async2sync` (asynchronous resets in their synchronous form on both sides), `equiv_simple -seq 0`
   proves the combinational pairs and `equiv_induct -seq 1` the registers. Every register pair is left to the
   induction so that all of them sit in its hypothesis. Synthesis merges RTL registers that always hold equal
   values into one flip-flop: in the tile, `pending_q` and the memory's `rvalid_q` are one flip-flop. Only the
   two register pairs, both assumed, relate the two gold registers;
5. `equiv_status -assert` fails on any unproven pair.

**Compositional, both halves formal.** SAT does not prove an ABC-restructured SHA-256 round or binary32 adder
equal to its RTL when the whole datapath is one cone. Measured: the round's five-operand sum against ABC's
carry-save tree ran for hours, and the adder with its two barrel shifters never finished. So the proof has two
halves.

* **(a) The block around its arithmetic leaves.** Each block is synthesized with its leaves (`sha256_core`,
  `fp32_add`, `fp32_from_int`) kept as separate modules, and the gold side instantiates *those same leaf
  netlists*. On both sides every leaf instance is then cut out (`expose -evert`): its output pins become inputs
  shared by gold and gate, and its input pins become outputs that must be proven equal. The cut is sound
  because identical leaf netlists that receive equal inputs produce equal outputs. It is not vacuous: a probe
  whose gate drives the leaf from the wrong net is rejected on the leaf's input pins, and both sides must cut
  exactly the same pins. This half covers everything around the leaves: every governance register, latch,
  counter and handshake.
* **(b) Each leaf netlist, exactly as synthesized inside the block, against the leaf's own RTL.** The leaves keep
  every operator's output as a named net (`(* keep *)`), so each pair's cone is one adder, shifter, comparator or
  leading-zero count.
  * In SHA-256 these are the round's partial sums, `t1`, `t2`, the new `a` and `e`, the schedule word and the
    final chaining additions.
  * In the adder they are the ordered operands, the alignment shift and sticky bit, the sum and difference, the
    leading-zero count, and the normalised and rounded significands.

  Keeping a net changes where synthesis may optimise, not the function: the SHA-256 / HMAC and binary32 test
  vectors re-ran unchanged.

Replacing a leaf netlist inside the block by the leaf RTL it was proven equivalent to preserves equivalence. So
(a) and (b) together give the block's netlist against the block's RTL.

The induction quantifies over every state with equal pairs, reachable or not, so the RTL must be defined in every
state. An out-of-range part-select is `x`, and the netlist may implement `x` as anything. The telemetry's MAC
byte select `snap_q[tmsb -: 8]` is one such case: its 8-bit index can only pass the 176-byte snapshot in states
the RTL never reaches. It is now guarded, like the receipt read port, and returns 0 there.

`equiv_induct` proves the inductive step: gold and gate cannot diverge once every paired net agrees. The resets
are free inputs of that step, so the reset values are inside the proof: a paired register whose reset value
differed between RTL and netlist would fail the step in which the reset is asserted. What the step cannot give
is the start, the state before the first reset, which is arbitrary on both sides. That is checked by
co-simulation: the netlist (`gatesim`) runs against the RTL (CXXRTL) from reset on 2,000 random cycles, and every
output is compared after every edge.

**Clocks, checked structurally.** Yosys' SAT model steps every flip-flop of both designs together and ignores
what drives a clock pin, so a flip-flop moved to another clock (a data signal, the falling edge) would pass the
proof. Before any proof, `equivalence.structural_offenders` therefore requires every flip-flop of the gate
netlist to take its clock straight from its module's `clk` port on the rising edge (every governance `always_ff`
is `posedge clk`), every kept-leaf instance to receive that clock, and no other state element (latch,
coarse-grained cell) or unknown cell. An offender rejects the netlist without a proof.

| Proof (generic gates; post-fix run of VERIFICATION_REPORT §9.9, all run concurrently) | Pairs | Proven | Seconds |
|---|---|---|---|
| (a) `cycle_auth_gate` around its SHA-256 leaf | 11,089 | 11,089 | 832 |
| (a) `vcad_hw_telemetry` around its SHA-256 leaf | 11,447 | 11,447 | 965 |
| (a) `verif_native_tile` around its two binary32 leaves | 2,294 | 2,294 | 558 |
| (b) `sha256_core` as synthesized in the gate, against its RTL | 2,638 | 2,638 | 571 |
| (b) `sha256_core` as synthesized in the telemetry | 2,638 | 2,638 | 622 |
| (b) `fp32_add` as synthesized in the tile | 408 | 408 | 12 |
| (b) `fp32_from_int` as synthesized in the tile | 34 | 34 | 2 |

The pairs of the gate include the always-on tamper latch (`u_core.tamper_q`), the remaining-cycle counter and its
complement shadow (`rem_q`, `rem_n_q`), the capabilities quota, the gate state, the anti-replay window's high-water
mark (`u_window.hwm_q`) and `compute_en`. Gate 2's `gate_level` step runs the structural clock check, all seven
proofs and the four planted edits below concurrently. It writes `reports/gate_level.md`, and the checklist tests
reuse its cached verdicts.

**The trap (#27).** The edited netlists are checked against the signed-off netlist, which is itself proven
against the RTL, so by transitivity against the RTL. Four edits are each rejected:

* **One mutated gate on the tamper latch's input** (NAND <-> NOR) leaves the latch and the outputs it drives
  unproven.
* **One mutated gate inside the SHA-256 leaf** (NAND <-> NOR in the cone of the round's partial sum `t1_a`) is
  rejected by the leaf proof. A trojan in a shared leaf is therefore caught, not assumed away.
* **A trigger-vector trojan** forces `tamper_fused` low while a 64-bit pattern sits on `floor_id`. It is built
  from 156 added generic gates: 27 inverters, a 64-input AND tree and the gating. It survives 2,000 cycles of
  random simulation of golden versus trojaned netlist with tamper events (every output agrees in every cycle);
  only the proof sees it.
* **The tamper latch's flip-flop clocked from `floor_we`** instead of `clk`, so that a tamper trip is latched
  only when the floor register is written. No gate changes, and the proof alone accepts such an edit (a test
  shows it on a small design); the structural clock check rejects it.

The latch itself is now a complementary pair (§17.5); both flip-flops, `u_core.tamper_q` and
`u_core.tamper_n_q`, are paired and proven.

### 20.2 Area, cell and critical-path overhead `[VERIFIED_IN_TOOL]`

The figures cover every governance block of the repository (`hwgov.eda.overhead`, `reports/gate_level.md`).
Every netlist comes from the recipe of the equivalence proofs (arithmetic leaves kept as modules, then
flattened). Only the three blocks marked *proven* are the very netlists the proofs of §20.1 sign off; the other
blocks are synthesized the same way but not equivalence-checked. Transistors are Yosys' `stat -tech cmos`
estimate. Logic depth is the longest path in gate levels from a port or flip-flop to a port or flip-flop: the
critical path in unit gate delays.

| Block | Role | Equivalence | Cells | Gates | Flip-flops | Transistors | Logic depth |
|---|---|---|---|---|---|---|---|
| `cycle_auth_gate` | governance: lease gate | proven | 36,280 | 31,567 | 4,713 | 112,084 | 149 |
| `vcad_hw_telemetry` | governance: VCAD meters, RCP1 receipts | proven | 36,761 | 31,500 | 5,261 | 114,078 | 104 |
| `guaranteeable_mem_ctrl` | governance: Guaranteeable Memory | – | 12,465 | 9,981 | 2,484 | 38,484 | 42 |
| `conf_net_logger` | governance: network logger | – | 23,740 | 20,667 | 3,073 | 73,574 | 104 |
| `act_telemetry` | governance: ACT1 receipts | – | 28,920 | 24,880 | 4,040 | 88,984 | 104 |
| `act_tile` | baseline compute tile | – | 17,573 | 15,922 | 1,651 | 60,192 | 68 |
| `verif_native_tile` | baseline compute tile | proven | 22,387 | 21,478 | 909 | 79,528 | 718 |

The five governance blocks together have 138,166 cells, 427,204 transistors and 19,571 flip-flops: 7.9 times the
cells of `act_tile` and 6.2 times those of `verif_native_tile`. The latter already contains one
`guaranteeable_mem_ctrl` (its local memory), so that baseline includes some governance logic itself. Most of the
governance logic is two things:
* the SHA-256 / HMAC cores, one in each of the gate, the telemetry, the logger and the ACT1 receipt unit;
* the 64-bit counters, the gate's each with its complement shadow (§17.5).

The reference tiles are deliberately small, with four MAC lanes each. The comparison says how large the governance
logic is next to them, not next to a production die. For scale only: a die of 10^10 transistors would carry about
4.3 × 10^-5 of its transistors as this logic per governed instance, by the generic-gate estimate. The netlists are
also not area-optimised: the kept arithmetic leaves constrain synthesis, and an area-driven flow may shrink them.

The governance blocks' depths (42 to 149 gate levels) sit between `act_tile` (68) and the binary32 tile (718, four
adders in a chain). Whether the gate needs pipelining at a target clock is for sign-off on a real library to
decide (`[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]`).

### 20.3 Zero-knowledge VCAD proofs (`tools/zk_vcad`, checklist item #28) `[PROTOTYPE_CRYPTO_REQUIRES_AUDIT]`

No SNARK / STARK crate is cached offline, so `zk_vcad` (Rust) implements the specification's fallback. It uses
Pedersen commitments over Ristretto255 (`curve25519-dalek` 4.1.3, already vendored for the firmware). Proofs
combine Schnorr linear-sum proofs with bit-decomposition range proofs (Cramer-Damgard-Schoenmakers OR-proofs per
bit, sharing one challenge). Fiat-Shamir runs over a SHA-512 transcript that absorbs the whole statement first.
There is no polynomial commitment, no FRI and no circuit.

**Trust model.**
* **Issuers.** A chip's secure processor commits to its period meter deltas (capabilities-class active cycles,
  active cycles of every class, whole-chip idle cycles) with fresh blindings, Ed25519-signs the commitments
  (`verify_strict`) and hands the openings to the operator. A checkpoint notary commits to a checkpoint digest
  and its creation epoch. A chip records each internal R&D execution, with a commitment to the digest of the
  checkpoint it ran.
* **What the verifier sees.** Only signed commitments; the operator proves statements about them.
* **What the operator controls.** Only the slack values, and those are range-proved.

**Statement 1 (quota and completeness).**
* Every registered chip reports exactly one signed period receipt.
* `sum(cap) + s_q = capabilities_quota_cycles`, with `s_q` in `[0, 2^bits)`.
* `capacity - tolerance <= sum(active + idle) <= capacity + tolerance`, as two slack range proofs with their
  linear-sum proofs.

**Statement 2 (deployment lag).**
* Every registered chip reports exactly one signed period receipt, as in Statement 1, and each receipt's signed
  execution count forces every internal R&D execution receipt of that chip to be present (sequence numbers
  `0 .. exec_count - 1`). Neither a whole chip nor an execution can be left out. (Before the audit fix of
  VERIFICATION_REPORT §9.8, F1, Statement 2 had no registry: leaving out a chip's period receipt together with
  its executions, or everything, verified.)
* The registry is part of the public statement, so the verifier must compare it with its own authoritative list
  of chips (the treaty's chip registry), for both statements.
* For each execution, a Schnorr proof shows its committed digest equals that of the notarised record it links.
* A slack range proof shows `creation_epoch + lag_days * 86,400 + s = exec_epoch`.
* The link between executions and records is public; hiding it would need a one-of-many proof, which is not
  implemented.

**Soundness (sketch).** Every component is a Sigma protocol with special soundness, so a convincing prover knows
openings with `committed + slack = bound (mod l)` and every slack in range. All magnitudes are far below the group
order: issuer values below 2^64, at most 2^20 receipts, `bits <= 127`, and `l > 2^252`. So the congruence is an
integer equation and the inequality follows.

**Zero knowledge.** Each component is special honest-verifier zero knowledge, and a Pedersen commitment with a
uniformly random blinding is perfectly hiding. Here the blindings are not uniformly random: issuers and prover
draw them from `pedersen::Drbg`, SHA-512 in counter mode keyed by a 32-byte secret seed and by the message or the
statement (standing in for the chip's TRNG). The commitments therefore hide only computationally: as long as the
seed stays secret and SHA-512 behaves as a pseudorandom function. The test reads the statement and the proof and
finds no counter value in either.

**Tests (#28).**
* **Completeness.** Honest witnesses prove and verify.
* **Overflow.** A 1-cycle quota overflow is refused by the honest prover, and the cheating prover's proof fails
  under any randomness.
* **Forged receipts.** A forged receipt (re-signed by an unregistered key), an altered receipt (a commitment
  swapped after signing) and a withheld receipt are rejected; so are a Statement 2 that leaves out a whole chip
  (its period receipt and its executions) and an empty Statement 2.
* **Young checkpoint.** A checkpoint younger than the lag is refused, and its forged proof fails.
* **Binding.** A proof does not verify against a changed statement, even a true one.

Rust: 21 tests; Python bridge: 7.

| Statement (release build, median of 5) | Items | Slack bits | Proof bytes | Prove | Verify |
|---|---|---|---|---|---|
| 1 quota and completeness | 12 receipts | 64 | 24,864 | 143.9 ms | 83.9 ms |
| 2 deployment lag | 24 executions | 40 | 126,720 | 861.4 ms | 447.9 ms |

Proof size is exact: `3 * (32 + 128 * bits + 64)` bytes for Statement 1, and `n * (64 + 32 + 128 * bits + 64)`
for Statement 2; Gate 2's `zk_vcad_bench` step fails if a measured size differs. The timings are those of the
post-fix run (VERIFICATION_REPORT §9.9). They depend on the host and its load and vary from run to run: every run
records its own in `reports/zk_vcad_bench.md`.

### 20.4 Limits

* Generic gates are not a PDK. The equivalence proves the synthesis step, and the overhead counts cells,
  transistors and gate levels; area in µm² and timing in ps need a standard-cell library and sign-off
  (`[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]`).
* The induction's start is co-simulated, not proven. The reset values of paired registers are inside the proof
  (the resets are free inputs of the inductive step); the state before the first reset is arbitrary on both
  sides, and from reset the netlist and the RTL are compared on every output for 2,000 random cycles.
* Clock pins are outside Yosys' SAT model. The structural clock check covers this repository's single-clock,
  rising-edge blocks; a design with several clocks or clock gating inside a block would need a clock-aware
  equivalence tool.
* Steps after the checked netlist are outside the proof: placement, scan insertion, ECOs and the mask. Each
  needs its own equivalence check against this netlist.
* `zk_vcad` is a prototype that needs a cryptographic audit. Its soundness rests on the discrete-log
  assumption in Ristretto255, the random-oracle model for Fiat-Shamir, Ed25519 unforgeability, and honest
  issuers: the chip commits to its own counters. It proves arithmetic over committed, signed values, not that the
  values are truthful; the hardware meters and the audits do that. Hiding is computational (DRBG blindings).
* The firmware does not yet hold the Pedersen issuer. The drill (§21.3) issues the ZK receipts with
  `zk_vcad`'s issuing code from the firmware-countersigned meter readings.

---

## 21. Extension I — fault injection, side channels, multi-cluster drill

### 21.1 Fault injection and partial-reset resistance (checklist item #22)

The fault-shadow hardening of §17.5 is exercised by glitches injected into the CXXRTL model of the RTL. Between
two clock edges a register's committed value is overwritten (`CxxrtlSimulator.force`), as a laser, EM or
voltage glitch corrupts a flip-flop, and the gate's response is observed:

* forged `remaining_cycles` and capabilities-quota increments, the state forced from STALLED to AUTH, an illegal
  state encoding, and a *consistent* corruption of the counter and its shadow to zero while authorised each
  stop compute in the cycle of the fault and burn the tamper fuse at the next edge;
* a campaign over all 264 bits of the shadow-protected registers (state, remaining cycles, quota, the tamper
  latch and their complements), one single-bit flip each at a random point of a lease: 264 of 264 detected in
  the same cycle, compute never resumes, and no flip yields a cycle beyond the lease;
* a fault that clears the latched tamper (`tamper_q := 0`) or sets its complement (`tamper_n_q := 1`) while the
  fuse is still burning keeps `tamper_fused` and the burn request up, and the pair heals to the latched encoding
  at the next edge;
* a functional-reset pulse between edges in the middle of a lease stops compute until a fresh lease; the old
  lease stays dead once the guarantee processor restores its replay floor; resets never touch the tamper latch;
* a tamper while the functional reset is held still latches (the latch is in the always-on domain);
* once fused, neither warm resets nor a power-on reset with the battery removed clear `tamper_fused`: the
  burned fuse is sensed;
* extra clock edges only consume lease cycles.

Not covered: two coordinated faults that corrupt an unprotected register (the class mask, the lag policy, the
cleared checkpoint) or a register and its shadow consistently away from zero. Those are laser-precision
attacks for the physical lab (THREAT_MODEL §8.7).

### 21.2 Constant-time crypto and side-channel warden (checklist item #29)

* **Structural.** Every comparison of a secret-derived value in the firmware goes through `crypto::ct_eq`
  (`subtle`). The scan found one ordinary comparison, of a license's snapshot nonce and digest; it is now
  `ct_eq` with a non-short-circuit `&`. The `zk_vcad` prover uses no variable-time group arithmetic:
  `vartime_*` appears only in `verify_*`, on public data. Its range prover no longer branches on a secret bit:
  the bit travels as a `subtle::Choice`, both candidates of every bit-dependent value (the simulated branch's
  target, the two commitments R0 / R1, the challenge c0, the responses s0 / s1) are computed, and one is taken
  with a constant-time select (`conditional_select`, six of them). That is checked at source level (no `if` /
  `match` on a bit in `prove_range`); the compiled prover is not timed, and it runs on the operator's own
  infrastructure, where the secrets already are.
* **RTL cycle invariance.** The cycle-lease gate's verdict on an ACG1 message comes after exactly the same
  number of cycles, with the same `ls_ready` handshake in every cycle, for a valid message, a tag wrong in its
  first or its last byte, and a chip ID wrong in its first or its last byte. The tag and ID checks are
  full-width combinational comparisons evaluated at a fixed cycle after the HMAC.
* **Compiled PUF decoder.** In the release build (x86-64 assembly) `puf::decode` and `puf::encode` have one
  conditional jump each, the loop exit on the public bit position. LLVM had compiled the masked majority select
  back into a branch on the secret vote count; the bits now travel as `subtle::Choice`, and the test reads the
  assembly to keep it so.
* **Noise-bounded microbenchmark** `[CALIBRATED_SIMULATION_ONLY]`. `ct-bench` (firmware crate) follows dudect
  (Reparaz, Balasch and Verbauwhede 2017): randomly interleaved classes, the slowest 10 % cropped, Welch's t. The
  tests require |t| < 10 for `ct_eq` on equal versus first-byte-different buffers (4 KiB and 32 B) and for
  `puf::reconstruct` on a fixed versus random enrolled seeds, and |t| > 10 for two positive controls measured the
  same way: an early-exit comparison and a reconstruction whose decoder branches on each vote. The controls show
  that the method sees such a leak on this host. The t values themselves vary from run to run and are not
  recorded; they come from this Windows / WSL2-class machine, with scheduler and VM jitter, not from the target
  secure processor.

### 21.3 End-to-end multi-cluster treaty drill (checklist item #30) `[VERIFIED_IN_TOOL]`

Three clusters of heterogeneous nodes advance in lockstep, one clock edge at a time:

* an inference GPU node (4 nm);
* a spatial-dataflow training node (7 nm);
* a die array of 256 mature-node dies (28 nm).

Each node is a `cycle_guard_top`, the lease gate plus the VCAD telemetry, simulated from its RTL in CXXRTL. Each
runs under its own guarantee-processor firmware (`flexheg-sim`), with its own PUF and enrollment seed, so each is
a distinct chip with its own device ID.

1. **Coverage.** The architecture-agnostic rules (§19.2) count every node type as an AI chip. The networked fleet,
   48 hosts per cluster, is one covered chip cluster. The admission controller registers its links at the
   declared facilities.
2. **Honest period.**
   * Every node gets a lease. The training node's lease carries a 200-cycle capabilities quota.
   * The training node's scheduler runs capabilities work while its gate grants it, then serves inference.
   * The silicon meters show exactly 200 capabilities cycles. They are MACed by the telemetry, verified and
     countersigned by the firmware, and verified again by the test.
   * The auditor's Annex B.2 canary is in the ledger with its class and size.
   * Each node's compute tile runs behind that node's gate: `act_tile`'s gate-level netlist for the energy and
     the RTL `act_node` for the ACT1 receipts. Cycle by cycle, the gate's `exec_en` and the work the node's
     scheduler dispatched drive the tile, and the receipts carry the node's chip ID, its current lease and the
     telemetry key its firmware provisioned. The power residual (§18.4) explains every node's metered energy by
     its attested counters.
   * The `zk_vcad` disclosure proves that the fleet's capabilities cycles stay within the 300-cycle treaty quota,
     and that active plus idle cycles stay within the contracted capacity.
3. **Breach period.**
   * A second lease grants the training node 400 capabilities cycles. The period's disclosure would exceed the
     treaty quota, and the honest prover refuses to produce it.
   * Once the quota is spent, the training node reports idle: its gate attests whole-chip idle and disables its
     tile, while hidden training runs on an unmetered netlist on the same rail. The power residual flags that
     node, and no other node.
   * The auditor's second canary is missing from the lab's job ledger.
4. **Art. 8 suspension and Annex C revocation.**
   * The Agency's emergency suspension becomes one signed `SUS1` order per chip.
   * Each firmware verifies its order. An order addressed to another chip is refused (`ERR WrongDevice`), and
     that chip's suspend line stays low.
   * The gate's fail-safe suspend pin is driven by the firmware's verified suspension state (its `STATUS`
     reply). All three gates drop `compute_en` on the exact next clock edge, and stay stopped when the line is
     then cut: the gate holds the suspension itself.
   * Every lease issued so far is void. A lease ID that the serving node never used, but that lies below the
     orders' floor, is refused as revoked (`ERR Revoked`), not just as a replay. A lease issued after the order
     (its ID at the floor) lifts the suspension on that node, and compute resumes there only.

The drill shows that the evidence and the actions chain together end to end, on RTL gates under real firmware.
It does not show operational timeliness or organisational response. Four parts are not tied to the nodes, each
for a stated reason:

* the tile windows replay each node's recorded gate trace after the period instead of running beside the gate;
  nothing flows from a tile back to its gate, so the replay is exactly the co-simulation;
* the canary ledger is the lab's own software job log, which is what canaries exist to test, so the drill,
  playing the lab, writes it; the reconciliation is the auditor's code;
* the hidden training is the attack itself: an unmetered netlist on the node's rail, simulated at gate level;
* the ZK period receipts are issued by `zk_vcad`'s issuing code from the firmware-countersigned meter readings;
  the firmware does not yet hold the Pedersen issuer (§20.4).

### 21.4 Limits

* **Faults.** The campaign injects one fault at a time into RTL simulation, by forcing a register's value
  between clock edges. Two coordinated faults that corrupt a register and its shadow consistently are not
  detected, and nor is a fault in an unprotected register (THREAT_MODEL §8.7). Laser, EM and voltage-glitch
  behaviour of real silicon is a lab item (`[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]`).
* **Timing.** The microbenchmarks bound timing differences on this host only. The target secure processor's
  caches, pipeline and power side channels need lab measurement. The ZK prover's constant-time selects are
  checked at source level, not timed.
* **Drill.** The drill is a simulation: synthetic workloads and a simulated rail.
