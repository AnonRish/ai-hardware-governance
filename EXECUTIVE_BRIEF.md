# Executive brief

## What this is

An open, reproducible **reference repository for AI-hardware governance**: designs, reference
implementations, simulations and formal proofs for the verification mechanisms described in four public
documents — the Hardwired Pause feasibility study (HP), *AI 2027*, *AI 2040 Plan A* and MIRI's
*Mechanisms to Verify International Agreements About AI Development*. Everything is defensive: compliance
verification, anti-tamper protection, dataflow isolation, and anomaly detection over aggregate telemetry.

**It is not hardware.** Nothing here is tapeout-ready, nation-state tamper-proof or physically verified.
The results are what software tools reported for RTL models, firmware running in a host simulator, Python
and C reference code, and CAD/schematic drafts. What a foundry or lab must still establish is listed in
`FOUNDRY_AND_LAB_HANDOFF.md`; the adversary and every trust assumption are in
`THREAT_MODEL_AND_ASSUMPTIONS.md`; exact commands and counts are in `VERIFICATION_REPORT.md`.

## What was built

| Module | Mechanism | Main artifacts |
|---|---|---|
| 1 | **Authenticated-Weight Inference-only Chip (AWIC)**: weights hash-authenticated before any inference (one flipped bit wipes and locks the core); exactly three commands, no generic matrix multiply, no debug/test ports in production; every batch needs an HMAC ticket derived from a CPU-TEE classifier signature. A generator for hard-wired-weight chips (HWIC), a static GEMM-laundering auditor, and a residual-training-capacity estimator | `rtl/awic`, `rtl/hwic`, `src/hwgov/{audit,msic,awic}` |
| 2 | **FlexHEG guarantee processor**: fail-closed zeroization FSM and OTP anti-rollback counter in RTL; `no_std` Rust firmware for attestation, PUF-derived keys, n-of-n "continue" heartbeats, offline FLOP licences bound to signed weight-shard snapshots, location responses and pod-bound bandwidth-window tickets; enclosure and board drafts | `rtl/flexheg`, `firmware/flexheg`, `cad/` |
| 3 | **Datacenter verification boundary**: internationally operated router that never holds plaintext and enforces payload shape; network tap with commit-reveal, non-gameable sampling feeding a secure-recomputation verifier; bottlenecked single-layer inference; pod interconnect shaper (RTL, formally proven) and a Linux gateway core; bandwidth calculator; ≤ 1 MB/s transparency exporter; workload-signature telemetry with power/FLOP reconciliation | `rtl/interconnect`, `netgw/`, `src/hwgov/{router,recompute,beacon,interconnect,transparency,telemetry}` |
| 4 | **Accounting and provenance**: latency-based location attestation; hash-chained signed wafer logs with sampling plans; the HP compute ledger; certified-random training initialisation and data order with transcript verification; multi-GPU TEE attestation chain; cryptographic escrow; proof-of-work validation | `src/hwgov/{location,fab,ledger,training_proofs,tee_chain,escrow,pow}` |

## Verification status (all observed in tool on 2026-11-18/19)

* **Gate 1 — clean builds:** 13/13 checks, 0 errors and 0 warnings — strict SystemVerilog lint of 22 RTL tops,
  Yosys synthesis of 17 tops (3 also for a Xilinx 7-series FPGA), ruff + strict mypy on 82 Python files,
  cargo build / clippy (pedantic, warnings as errors) / fmt, MSVC `/W4 /WX` for the C core, 3 OpenSCAD
  renders, 3 KiCad ERC runs.
* **Gate 2 — behaviour:** 228 tests pass (0 failures), including RTL co-simulation against golden models and
  the Rust firmware driven by an independent Python harness; 17 Rust unit tests; 29 native C checks; **13
  SymbiYosys tasks PASS** — k-induction proofs of the weight-lock FSM, the classifier-signature gate, the
  zero-intermediate-exposure invariants, the chip boundary, the zeroization FSM, the anti-rollback counter
  and the interconnect shaper (at production parameters), plus reachability covers.
* **Adversarial checklist 1–9:** each item is backed by passing negative tests (and, for 6 items, formal
  proofs): operand injection / activation readout unreachable; one-bit weight tamper locks the core; missed
  heartbeats or tamper trips brick and zeroize; altered outputs and bypassed workloads are caught by
  recomputation and reconciliation; rollback and replayed licences rejected; classifier-gate bypass stalls
  the chip; reverse gradients blocked and DiLoCo/CocktailSGD-style synchronisation throttled and alarmed;
  training at 50 % duty cycle or with hidden recomputation FLOPs flagged; split-run training detected.
* **Gate 3 — red team:** 17 findings (1 high in the protocol model, 4 medium, 6 low, 6 informational). All
  high and medium findings were fixed with regression tests — e.g. bandwidth-window tickets accepted for the
  wrong pod, an exfiltration channel through padded router responses, a training-transcript verifier that
  trusted the prover's key, and a fab log whose newest records could be silently withheld. Gates 1 and 2
  were re-run on the fixed code and pass in full. Three low-impact items remain as documented residual risks.

## Reproduced figures from the source documents

* **MIRI interconnect analysis:** 85 KB/s and 17 KB/s token bandwidth, 278 KB per batch, 12.5 and 1,250
  tokens/s pipeline throughput reproduced exactly; 812 GB, 131 GB/s and 13.1 MB/s within 1 % (MIRI's 812 GB
  implies ~406 billion rather than 405 billion parameters). The shaper's synthesized ceiling never exceeds
  125 KB/s.
* **HP compute ledger:** covert-evasion threshold 6.4M H100e and breakout threshold 180M H100e (computed 6.38M
  and 175.5M with HP's unrounded chain), allowances 1.6M / 44M, every ledger percentage HP quotes, the
  inference-only φ = 10⁻⁴ example (310k H100e, ~2 orders of magnitude of headroom), ~10 years of durability at
  57 %/yr efficiency gains. One figure was **not** reproduced exactly: HP's mid-2027 threshold of 14M computes
  to 13.4M.
* **HP fab sampling:** 2,400 chips per line per year detect a 1 % diversion within six months with probability
  0.9502 (Poisson), 0.9504 (exact), 0.950 (Monte Carlo).

## What the results do not show

Silicon behaviour, physical tamper resistance, PUF quality, side-channel leakage, fault-injection
resistance, real-world telemetry detection rates (all telemetry here is synthetic), Linux eBPF behaviour
(the eBPF program was never compiled: no clang or kernel on the build host), and the security of real
confidential-computing GPUs — which MIRI notes are single-GPU and not designed against advanced physical
attackers. These are the work items in `FOUNDRY_AND_LAB_HANDOFF.md`.

## How to reproduce

```
python tools/verify.py --gate 1
python tools/verify.py --gate 2
```
