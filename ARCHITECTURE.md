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

Page numbers below are the printed page numbers (identical to PDF page indices for A40, A27, MIRI).

---

## 1. Toolchain actually available (inspected 2026-11-15) and substitutions

| Requested tool | Status on this host | Substitute used (and why it is at least as strict where possible) |
|---|---|---|
| `verilator --lint-only -Wall` | **not installed** (WSL Ubuntu unresponsive) | **slang** (`pyslang` 12.1.0, IEEE 1800-2017 compliant elaborating compiler) with all warning groups enabled and warnings promoted to errors, plus Yosys `check -assert`, `-noautowire`, latch/multi-driver checks |
| `iverilog` / Verilator simulation | **not installed** | **Yosys CXXRTL** → C++ → **MSVC 14.44** DLL → Python `ctypes` testbenches (cycle-accurate simulation of the Yosys-elaborated RTL) |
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
  interconnect/ pod_rate_limiter.sv
  audit_fixtures/  deliberately vulnerable designs the auditor must flag
formal/     *.sby jobs + formal wrapper modules
src/hwgov/  Python reference implementations (see §4–§7)
tests/      pytest suites (unit, property, adversarial, RTL co-simulation)
firmware/flexheg/   Rust crate `flexheg-fw` (no_std core + `flexheg-sim` host binary)
netgw/      tc generator output samples, eBPF program + natively-tested token-bucket core
cad/openscad/  cad/kicad/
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

Runner: `python tools/verify.py {gate1|gate2|formal|all}` writes `reports/*.json` and raw logs.
