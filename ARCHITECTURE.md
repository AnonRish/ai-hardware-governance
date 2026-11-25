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
  interconnect/ pod_rate_limiter.sv  op_limits_gate.sv                           (op_limits: Extension B.2)
  integration/  awic_leased_top.sv  (AWIC behind the cycle-lease gate, gated datapath clock)
  audit_fixtures/  deliberately vulnerable designs the auditor must flag
formal/     *.sby jobs + formal wrapper modules
specs/      protocol_schema.json (single cross-layer schema) · golden/ (Python→Rust→RTL golden vectors) ·
            vcad_policy_params.json · vcad_attacks.json · technique_whitelist.json · vcad_disclosure.schema.json
src/hwgov/  Python reference implementations (see §4–§7, §9–§14)
            annexc/ (lease protocol, gate twin, golden vectors, authorization server) · treaty/ (CCC/TPP,
            registry, FLOP tiers, whitelist, compliance, op limits) · perimeter/ (Annex B.2 perimeter, auditor
            log, canaries, ZDR gate, deployment-lag gate) · vcad/ (accounting, Supplement C classifier,
            disclosures, two-tier auditing, pacing simulator)
tests/      pytest suites (unit, property, adversarial, RTL co-simulation); ext_a_* … ext_d_* for Extensions A–D
firmware/flexheg/   Rust crate `flexheg-fw` (no_std core + `flexheg-sim` host binary)
netgw/      tc generator output samples, eBPF program + natively-tested token-bucket core
cad/openscad/  cad/kicad/
docs/fetched/  provenance + structured extraction of the live sources (PAI, AIF, MIRI26) and the FLI map
scripts/    verify_all.sh (master runner: Gate 1 + Gate 2 from scratch, fail-fast, logged)
tools/      verify.py (gate runner), z3shim/, sim build helpers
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
