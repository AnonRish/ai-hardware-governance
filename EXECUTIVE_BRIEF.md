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

## Extensions A–D (2026-11-19): FLI Draft Articles, MIRI 2026 agreement, Pacing AI / VCAD

The four modules were extended so that mechanisms from three further sources — the FLI/CIGI *Draft Articles*
(2026), MIRI's 2026 ASI-agreement draft (arXiv:2511.10783v3) and the Pacing AI / Verified Compute Allocation
Disclosures proposal (Supplements A–D) — work as one verified chain, from a signed authorization to a
silicon-attested receipt and a published disclosure.

| Extension | Mechanism | Main artifacts |
|---|---|---|
| A (Module 2) | **FLI Annex C cycle leases in silicon**: an authorization is a signed file with a number of clock cycles, a target chip and an ID; the chip runs exactly that many cycles and stops at the start of the next one, refuses replayed IDs and other chips' leases, and resumes on renewal; suspensions (Art. 6/7.11/8/16) are reversible, physical tamper wipes the firmware and blows a fuse permanently. Per-workload-class quotas and deployment-lag checkpoints extend it for VCAD. Signed meter receipts count active, whole-chip-idle and stalled cycles. Three enforcement modes reconcile Annex C with the legacy irreversible brick. | `rtl/flexheg/cycle_*`, `vcad_*`, `rtl/integration/awic_leased_top.sv`, `firmware/flexheg`, `specs/protocol_schema.json` |
| B (Module 3) | MIRI26 covered-chip-cluster classifier and admission control; Mandatory Power-Off, FLOP/s, memory-bandwidth, precision caps and an inter-chip latency floor in RTL; FLI Annex B.2 digital perimeter between prover and neutral verifier; auditor-held log; canary jobs; ZDR and deployment-lag gates | `rtl/interconnect/{op_limits_gate,link_latency_floor}.sv`, `src/hwgov/{perimeter,treaty}` |
| C (Module 4) | MIRI26 Article V chip registry (120/90/14-day rules, staged consolidation, destruction certificates, 700 W screening), exact-integer FLOP tiers, an AI Technique Whitelist checker, and an authorization server that issues leases only to providers with a valid six-month certificate, no suspension and a ≥ 5 % AI-gains tax attestation | `src/hwgov/treaty`, `src/hwgov/annexc/authz_server.py` |
| D | VCAD: exact H100e accounting, Supplement C classifier (capabilities by default), biweekly signed disclosures with non-cherry-pickable sampling, validators for five verification tiers (tier 5 adds silicon receipts and a zero-knowledge committed ledger), two-tier auditing, and a pacing / overhang simulator | `src/hwgov/vcad` |

**Reproduced figures (exact):** the PAI appendix example (595,941,600 H100e-hours; 64 / 2 / 19 / 4 / 4 / 7 %);
every PAI Supplement A/B error aggregate (baseline sum 15 / 114 %, p-norm 7 / 55 %, top-2 8 / 65 %, top-1
5 / 45 %; robust p-norm 2 / 6 %, top-2 2 / 7 % for Scenarios 1 / 2); AIF's 20 % + 6 % = 26 % against ~75 % —
a 2.88× cut ("~3×"), Cobb-Douglas 3^0.5 = 1.73× (1.55–1.93× for α = 0.4–0.6); the phantom-company lag
ln k / ln g; MIRI26's CCC thresholds (TPP 253,184, 1,280 GB, 25 Gbit/s, all "greater than").

**Findings made on the way** (all fixed): three formal formulations of the meters timed out and a fourth
had a counterexample from a missing invariant before the final proof closed; the end-to-end test exposed two
harness bugs and
a simulator-modelling gap (the CXXRTL model silently lost the edges of the AWIC's gated clock, so a leased AWIC
never advanced); a pre-existing Module 1–4 baseline failure (line-ending conversion of committed RTL).

**Gate 3 red team of the extensions** (`reports/redteam_extensions_findings.md`): a fresh-context audit
found 18 problems, all fixed with regression tests. The two critical ones:

* **ACG1 forgery** (reproduced here before the fix). A forged gate message with an all-zero MAC tag, timed to
  land when an abandoned MAC computation finished, was accepted by the gate. It authorized 1,000 compute
  cycles in simulation, and BMC found the same attack in 10 steps. The fixed receiver now has its own
  k-induction proof.
* **Lost state on power cycle** (from the auditor's code analysis: all of that state lived in RAM; the old
  simulator could not power-cycle, so it was not re-run). The anti-replay and suspension state was lost on
  every power cycle, so old leases became valid again. That state now persists in a rollback-protected store,
  every lease has a validity end, a suspension voids all earlier leases, the gate will not lock until the
  persisted floors are restored, and non-replay is proved across resets.

The high-severity findings were:

* stockpiled leases lifting a suspension;
* leases naming a chip the requester chose;
* a capabilities pool that could be pumped with unused leases;
* tier-5 disclosures that could leave a chip out;
* a grindable audit sample.

The medium findings concerned latches that a functional reset could clear, a whitelist checker that let
`torch.load` through, and the CCC bandwidth rule.

**Final from-scratch run** after the last edit (`scripts/verify_all.sh` with Verilator and Icarus required,
2026-11-25, 1 h 52 min, exit 0):

* **Gate 1:** 13/13 checks pass, with 0 errors and 0 warnings. That covers slang on 30 RTL tops, Yosys
  synthesis of 25 tops generic and 7 for Xilinx, ruff, mypy, cargo build, clippy and fmt, MSVC, OpenSCAD
  and KiCad.
* **Lint+:** Verilator and Icarus Verilog, both with `-Wall`, print nothing for any of the same 30 tops.
  Their first run found issues slang had not reported:
  * unused register bits;
  * one reset used both synchronously and asynchronously;
  * an index-width truncation;
  * constructs that Icarus 12 cannot elaborate or analyse.

  None was a functional bug, and all are fixed (`VERIFICATION_REPORT.md` §8.2).
* **Gate 2:** 28/28 checks pass:
  * 483 Python tests (0 failed, 0 skipped), including the RTL co-simulations and the Python → Rust → RTL
    chain;
  * 33 Rust tests and 29 native C checks;
  * all 24 SymbiYosys proof and cover tasks;
  * the adversarial checklist, 24/24 items.

**What the extensions do not show:** that a declared workload class is truthful (silicon only meters what
the scheduler declares — the semantic half is classifiers and auditors with an explicit error budget, ~6 %
of compute under the source's robust Scenario 2, above its ~5 % target); anything about the physical fuse,
enclosure, perimeter, battery-backed latch domain, rollback-protected store or clock-gating cell; and the
zero-knowledge prover's side-channel resistance.

## How to reproduce

```
bash scripts/verify_all.sh
python tools/verify.py --gate 1
python tools/verify.py --gate 2
```
