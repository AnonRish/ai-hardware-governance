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

## 5. Reproducing the in-tool evidence

```
python tools/verify.py --gate 1    # lint, synthesis, type checks, cargo, MSVC C, CAD checks
python tools/verify.py --gate 2    # pytest incl. RTL co-simulation, cargo test, C self-test, SymbiYosys, checklist 1-9
```

Tool substitutions used on the reference host (no Verilator / Icarus / native SymbiYosys or ABC; YoWASP
Yosys, CXXRTL + MSVC, libz3 through `tools/z3shim`) are listed in `VERIFICATION_REPORT.md` §1. A receiving
lab should re-run both gates with its own toolchain (e.g. Verilator lint, a commercial formal tool,
gate-level simulation) and compare.
