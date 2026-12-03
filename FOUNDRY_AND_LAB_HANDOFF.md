# Foundry and lab handoff

What a foundry, a hardware security lab, an EE/ME team or a red team must do before anything in this
repository could support a real deployment. Nothing here is tapeout-ready, nation-state tamper-proof or
physically verified; the evidence that *does* exist is in `VERIFICATION_REPORT.md`. Items below are the
`[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]` and `[DRAFT_REQUIRES_EE_ME_REVIEW]` work, per artifact.

## 1. Silicon: AWIC / HWIC (`rtl/awic`, `rtl/hwic`, `rtl/common`)

| Step | Why it is needed | Exit evidence |
|---|---|---|
| Scale parameters to a real model (the reference is a toy 16-token vocabulary, d = 8) and re-run every SBY job at the new size | k-induction depth and invariants were tuned at reference scale | SBY `PASS` at production size, or documented bounded-depth results |
| Synthesis on a real PDK; timing closure; gate-level logical-equivalence check against the RTL | proofs and co-simulation cover RTL only | clean LEC report; sign-off timing |
| Re-run the GEMM-laundering auditor on the *gate-level* netlist (and after every ECO) | synthesis/ECOs can create paths the RTL audit never saw | auditor `PASS` on the final netlist |
| DFT strategy that preserves "test mode wipes and locks" (HP fn. 43: absent beats gated) | scan chains are a classic readout channel | DFT review; production dies built without `AWIC_DFT_BUILD` |
| Physical design review of the weight store, attention buffers and key bus (no probe-able routes, shielding) | invasive probing is in the OC5 threat model | layout security review |
| Fault-injection campaign (voltage/clock glitch, laser, EM) on `awic_weight_auth` and `awic_batch_gate` | formal proofs assume fault-free logic | lab report: no lock bypass / ticket bypass found within the agreed budget |
| Defensive side-channel evaluation of the weight-auth and HMAC paths (leakage assessment such as TVLA, not key-extraction tooling) | weights / session keys must not leak through power or EM | leakage-assessment report with countermeasures |
| HWIC: generate from the real whitelisted weights; inspect the fabricated ROM/logic against the generator output | generation is deterministic here, fabrication is not checked | die inspection matches `rtl/hwic/hwic_manifest.json` |
| Residual training capacity of the realised chip (HP §6.4.4 "physical audit of a realized system") | the estimator bounds the *design* | measured bound feeding the φ term of the ledger |

## 2. FlexHEG guarantee processor (`rtl/flexheg`, `firmware/flexheg`, `cad/`)

| Step | Why | Exit evidence |
|---|---|---|
| Select a secure processor and port the `no_std` firmware; independent firmware review; secure-boot chain with the quorum release keys | the firmware runs here only in a host simulator | review report; measured boot on target |
| PUF characterisation (reliability across temperature, voltage, ageing; uniqueness; min-entropy) and re-derivation of the repetition-11 / 9-read parameters | the PUF is simulated | measured BER and entropy; adjusted code parameters |
| Tamper-sensor characterisation (mesh, lid, light, temperature, voltage, battery) and zeroization-time measurement under power loss | trip semantics are modelled; real sensors have thresholds and noise | false-trip and miss rates; zeroization completes before attack window |
| Battery and power-guard design review (`cad/kicad/power_isolation_guard`) | the KiCad drafts are ERC-clean only | EE review; isolation ratings, creepage, certification |
| Enclosure (`cad/openscad/flexheg_enclosure.scad`, `pod_faraday_rack.scad`, `bandwidth_switch.scad`): mechanical, thermal, EMC, optical pass-through and tamper-response testing | drafts are valid solids only (`DRAFT_REQUIRES_EE_ME_AND_SECURITY_LAB_REVIEW`) | ME/EMC test reports; red-team tamper attempts |
| Opto-isolated compliance bus and tamper-mesh monitor boards (`cad/kicad/...`) | schematics only, no layout | layout review, prototype tests |
| Secure clock source and anti-rollback fuse technology | clock faults and fuse behaviour are modelled | qualified parts; fault tests |

## 3. Interconnect limiter and gateway (`rtl/interconnect`, `netgw/`)

| Step | Why | Exit evidence |
|---|---|---|
| FPGA/ASIC bring-up of `pod_rate_limiter` on the real link (MAC integration, clock domain, line-rate test) | verified in simulation and formally at a 250 MHz parameter profile only | line-rate measurements matching the cap |
| Wire `win_auth` to the firmware's WIN1 verification (pod-bound tickets) | the strobe source is assumed trusted | integration test on hardware |
| Compile `pod_limiter.bpf.c` (`clang -O2 -target bpf`), load it under the kernel verifier, test under load | `[UNEXECUTED_OFFLINE]` here | verifier acceptance; throughput/drop measurements |
| Treat the gateway as defence in depth only | root on the host can detach it | deployment documentation |

## 4. Datacenter verification services (`src/hwgov/...`)

| Step | Why | Exit evidence |
|---|---|---|
| Implement the recomputation enclave on attested hardware with sealed keys | the enclave is a Python object | attestation reports; key-sealing review |
| Beacon ceremony among treaty parties (commit-reveal, withholding policy) | protocol is modelled | operational procedure; dry runs |
| Record real power / HFU / memory / network telemetry for each approved workload during code access; recalibrate the signature thresholds | detection results are on synthetic telemetry | measured false-positive and detection rates |
| Deploy location anchors; measure RTT distributions; secure anchor clocks | latency model is simulated | field measurements; soundness re-check with measured data |
| Integrate monitoring modules on exposure tools (signed wafer logs) and define inspector procedures | fab logging is a schema and reconciliation model | tool integration; inspection protocol |
| Multi-GPU TEE attestation on real accelerators once available, evaluated against an OC5-level adversary | MIRI p. 40, p. 70: current confidential computing is single-GPU and not designed for advanced physical threats | vendor + independent evaluation |

## 5. Extensions A–D: cycle-lease gate, telemetry, operational limits, perimeter, VCAD

| Step | Why | Exit evidence |
|---|---|---|
| Characterise the **tamper fuse** (`tamper_fuse_burn` → fuse → `fuse_sense`): one-time-programmable cell or anti-fuse, burn energy from the backup battery, read-back after reset and power loss, resistance to "un-blowing" | the fuse is an environment model in proofs and simulations; FLI Annex C asks for "microscopic fuses" that "permanently disable the chip" | qualified fuse technology; burn-under-attack and read-back tests |
| Implement the gated datapath clock of `awic_leased_top` with a qualified **integrated clock-gating cell** and close timing/skew; gate-level simulation of the exact-cycle stall | RTL `gclk = clk & en_n` is simulated with one extra evaluation per edge (`derived_clock_levels = 1`); no ICG, skew or glitch analysis was done | STA sign-off of the gated domain; gate-level sim showing exactly N edges per N-cycle lease |
| Wire `tamper_trip` to the enclosure sensors and `fw_wipe` / `key_zeroize` to the guarantee processor's flash and key store; measure zeroize and wipe time under power loss | the wipe is a status output here | lab measurements; wipe completes before the attack window |
| Fuse the straps `chip_id_i`, `profile_cfg`, `mode_cfg` and protect the key-load bus (`key_we` only before `key_lock`) | the assumption that the host cannot write `K_gate`/`K_tel` is structural, not proved for silicon | layout / key-bus review |
| Implement the firmware's **rollback-protected lease store** (`nvstore`: anti-replay window, last order ID, ruleset floor, revocation floor, suspension flag; the `LSN1` record) in tamper-protected non-volatile memory bound to a monotonic counter, with atomic commits; verify write-ahead behaviour under power loss mid-commit | the store's contract, record format and no-rollback rule are implemented and tested on a RAM model (`RamLeaseStore`, power cycles via `REBOOT`, faults via `NVFAULT`); the physical memory, its anti-rollback binding and torn-write behaviour are not | firmware review; power-cut-during-commit tests; rollback attempts (old record image) refused on hardware |
| Wire the gate's floor restore (`floor_we`, `floor_id`, `floor_ruleset`) from the guarantee processor on every gate reset, before `key_lock` | the gate refuses to lock until a floor is written but cannot judge its value; correctness rests on the firmware's persisted state | reset/power-cycle replay tests on hardware (old ACG1 and ACL1 refused) |
| Build the **always-on, battery-backed domain** (`aon_rst_n`) holding the tamper latch of `cycle_lease_core` and the power-off latch of `op_limits_gate`: battery supervision, isolation from the functional reset tree, `aon_rst_n` asserted only at battery connection | in RTL these are flops on a separate reset asserted once (formal environment and co-simulation); a domain whose reset an attacker can pulse could clear a latch | power-domain review; tests that functional resets and main-power cycles never clear either latch |
| Provide a **secure clock** for the guarantee processor (lease `not_after`, resume-order age) that never runs backwards and whose drift against the authorities' clocks is bounded | the firmware bricks on a backwards step; drift is not modelled | clock-source qualification; drift bound documented against `lease_validity_seconds` |
| Validate `core_busy` / `exec_en` against the real datapath (no busy path missing) | the whole-chip-idle rule is only as good as these signals | design review; silicon test that partial utilisation is never metered idle |
| Side-channel and fault evaluation of the receiver HMAC, telemetry HMAC and tag compare (defensive leakage assessment) | the RTL compare is not hardened against glitching | lab report |
| `op_limits_gate`: integrate with the board power sequencer (`power_enable`, high only while configured and running) and the per-op descriptor path; line-rate test of the token buckets at production widths | only proved formally (rates at reduced token widths) and co-simulated | measured FLOP/s and byte/s never above the configured cap; power actually removed in `PO_OFF` and before configuration, also after a functional reset under an order |
| `link_latency_floor`: place on every inter-chip link inside the enclosure, at the link's word width and clock; size `MAX_DELAY` for the policy range | proved and co-simulated at W = 32, MAX_DELAY = 16 only; the block adds latency, it does not authenticate the link | measured minimum link latency ≥ the configured floor at line rate |
| Annex B.2 **digital perimeter**: air-gapped facilities, the passive wire-tap hardware, gateway identity keys in HSMs, tamper-evident racks | the gateway protocol and three-way reconciliation are software only | facility inspection; tap calibration; HSM attestation |
| Chip registry identifiers (serials and FlexHEG device IDs from provisioning-time attestation), metered facility power for the 700 W/H100e screen, and on-site inspection procedures (MIRI26 Art. V, App. D) | registry rules and screening are software models; leases name the registered device ID | registered fleet with verified IDs; calibrated power meters |
| Randomness beacon for VCAD sampling (multi-party, published after each period) and a publication channel for each company's sampling-population commitment *before* the beacon pulse; commissioning receipts for every chip as the first-period tier-5 anchor | the beacon value, the population commitment and the opening receipts are trust-anchor inputs | operational beacon and commitment log with public audit trail; commissioning receipts archived by the registry |
| Independent cryptographic review of `hwgov.vcad.zk` (Pedersen commitments + CDS range proofs) and a hardened, constant-time prover implementation | textbook construction in Python integers; not side-channel hardened | review report; constant-time implementation |
| Calibrate VCAD error budgets on real audits | the attack table is the source's expert estimates | measured audit error rates |

## 6. Extensions E–I: composition, power calibration, gate level, ZK, faults

| Work item | What the repository establishes | What a foundry / lab must establish |
|---|---|---|
| Composed governance boundary (gate, telemetry, Guaranteeable Memory, network logger behind host MMIO) | assume-guarantee contracts per block and the system properties C1–C3, machine-checked in Lean, SMT-LIB2 and SymbiYosys (`[FORMALLY_PROVED_COMPOSABLE]`); the Lean / SMT MMIO non-interference is one-step | that the silicon integration is the composed top: no side port, DMA path or debug access around the controller, the logger or the gate; the proofs re-run after every integration change |
| Map the governance blocks to a production cell library; re-run RTL-vs-netlist equivalence (a commercial LEC or `eqy`) after synthesis **and after every later step**: placement, clock-tree and scan insertion, ECOs | generic-gate netlists of `cycle_auth_gate`, `vcad_hw_telemetry` and `verif_native_tile` proven equivalent to the RTL, compositionally with both halves proven (`hwgov.eda.equivalence`); reset values inside the proof, the state before the first reset co-simulated; every flip-flop checked structurally to be clocked by `clk` on the rising edge (Yosys' SAT model ignores clock pins); four planted edits rejected | equivalence of the taped-out netlist (and of each post-synthesis netlist) to the signed-off one, with a clock-aware tool wherever a block has several clocks or gated clocks; the same structural clock and reset review on the final netlist |
| Area, timing and power sign-off of the governance logic | cell, transistor and logic-depth counts of all five governance blocks against two reference tiles (generic gates, `reports/gate_level.md`); three of the seven netlists are the equivalence-proven ones, and all come from the equivalence recipe, not an area-driven flow | µm², ps and mW on the target process; the overhead against the production accelerator die |
| Silicon power calibration | a counter-only power model fitted and accepted on held-out simulated workloads, and residual and class-signature detectors over the auditor's fixed windows between consecutive receipts of one lease (`[CALIBRATED_SIMULATION_ONLY]`) | the same calibration against measured rail energy on silicon, per design and process; the rail meter bound to the receipts' cycles and the auditor's windows; a reset epoch or nonce in ACT1 receipts |
| Guaranteeable Memory and the logger on real hardware | logical zeroization before re-assignment, proved in RTL (C2); after a tamper, data stays unreadable through the controller and egress and logging are blocked combinationally | remanence and cold-boot behaviour of the real SRAM / HBM; a buffer clear after a tamper that does not wait for a host-held clock enable |
| Measured throughput of non-GPU parts | architecture-agnostic CCC rules with exact per-die shares, and an effective-TPP rule from reference kernels | audited reference-kernel runs on the actual parts; binding of measurements to shipped parts |
| `zk_vcad` | Pedersen + Sigma proofs over Ristretto255, with tests for completeness, overflow, forged / altered / withheld receipts, a withheld chip, lag and binding; exact proof sizes; timings measured; constant-time selects in the range prover at source level (`[PROTOTYPE_CRYPTO_REQUIRES_AUDIT]`) | an independent cryptographic audit; timing evaluation of the compiled prover; a TRNG for the blindings (here a SHA-512 DRBG); the Pedersen issuer inside the secure processor's firmware (the drill issues receipts with `zk_vcad`'s code); the verifier's own authoritative chip registry |
| Fault injection | single-bit flips of every shadow-protected register and of the tamper latch pair (264 bits), forged increments, glitched resets and extra clock edges in RTL simulation, with a fuse that needs several cycles of burn request; the registers without a shadow analysed in THREAT_MODEL §8.7 | laser, EM and voltage-glitch campaigns on silicon, including the unshadowed registers (the replay window, the mask and the lag policy are the most consequential) and coordinated multi-fault attacks |
| Side channels | constant-time comparisons and PUF bit selection in the firmware, checked in the compiled x86-64 code; dudect-style timing bounds on this host; cycle-invariant verdict latency in RTL | the target processor's build: timing, cache, power and EM evaluation of the firmware, the HMAC cores, the tag compares and the ZK prover |
| Multi-cluster drill | the evidence chain from canary to revocation, end to end, with three RTL gates under their own firmware and a compute tile behind each | an operational exercise with the real authorities, facilities and response times |

## 7. Reproducing the in-tool evidence

```
bash scripts/verify_all.sh          # everything below, fail-fast, logged to reports/verify_all.log
python tools/verify.py --gate 1    # lint, synthesis, type checks, cargo, MSVC C, CAD checks
python tools/verify.py --gate 2    # gate-level equivalence, pytest incl. RTL co-simulation and the
                                   # Python -> Rust -> RTL chain, cargo test, ZK bench, power calibration,
                                   # C self-test, Lean + SMT contracts, SymbiYosys prove + cover,
                                   # checklist 1-34
```

On the reference host `verify_all.sh` runs from WSL and drives the Windows toolchain (`USER` is the Windows
user name):

```
wsl env HWGOV_PYTHON=/mnt/c/Users/USER/Desktop/ai-hardware-governance/.venv/Scripts/python.exe \
    HWGOV_REQUIRE_VERILATOR=1 bash scripts/verify_all.sh
```

Tool substitutions used on the reference host (no native SymbiYosys or ABC; YoWASP Yosys, CXXRTL + MSVC
for simulation, libz3 through `tools/z3shim`; Verilator and Icarus run as linters only, from WSL) are listed
in `VERIFICATION_REPORT.md` §1, and those of Extensions E–I (Lean 4, Yosys `equiv_*` instead of EQY, generic
gates instead of a PDK) in §9.2. A receiving lab should re-run both gates with its own toolchain (e.g. an
event-driven or commercial simulator, a commercial formal tool, a commercial LEC, gate-level simulation on its
cell library) and compare.
