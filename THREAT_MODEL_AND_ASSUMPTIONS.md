# Threat model and assumptions

This document states who the designs in this repository are meant to resist, what each result does and
does not establish, and every trust assumption the designs rest on. It is part of the Gate 3 dossier; the
evidence for each claim is in `VERIFICATION_REPORT.md`, and findings from the red-team pass are in
`reports/redteam_findings.md`.

## 1. Adversary

* **Primary adversary — a treaty party acting as the operator.** MIRI asks readers to "imagine said
  efforts are carried out by the most advanced state actors, such as OC5 as described by Nevo et al.
  (2024), with physical access to the AI chips" (MIRI p. 11), and sets the goal of raising the cost of a
  violation "by multiple orders of magnitude (e.g., increase the time needed for a prohibited AI training
  run by >100x)". The HP paper distinguishes three violation models — *covert evasion*, *overt breakout*
  and *private evasion* (HP §3.1.1, §6.2) — which the compute ledger (`hwgov.ledger`) accounts for.
* **The adversary controls** the data centre, the host software (including root on every host), the
  network outside the treaty boundary devices, the inference/training workloads, the timing of its own
  messages, and — for the purposes of this repository's *software* checks — any value it can put on a wire.
* **The adversary does not control** (assumptions, not results): the inside of a FlexHEG enclosure or an
  AWIC/HWIC die, the treaty authorities' signing keys (a quorum is required, default n-of-n), at least one
  honest beacon participant, the anchor servers used for location attestation, the recomputation enclave,
  the fab tools' monitoring modules, and the inspectors.

## 2. What the results in this repository mean

| Kind of result | Establishes | Does not establish |
|---|---|---|
| RTL co-simulation (CXXRTL) against golden models | the RTL computes what its Python model computes on the stimuli run | anything about silicon, layout, timing closure, analog behaviour or side channels |
| SymbiYosys k-induction `PASS` | the stated properties hold for *every* input sequence of the RTL model (bounded only by the induction proof itself) | that the properties are the right ones, or anything below RTL (synthesis bugs, fault injection, glitching, laser/probe attacks) |
| Yosys / slang cleanliness | the RTL elaborates and synthesises without warnings or latches | functional correctness |
| Python / Rust tests incl. adversarial negatives | the implemented protocol rejects the specific attacks encoded in the tests | resistance to attacks not modelled; real-world parameter validity |
| Telemetry detection rates | the pipeline and its calibration logic work on the **synthetic** telemetry model | detection rates on real hardware — thresholds must be calibrated on measured data |
| OpenSCAD / KiCad checks | the drafts are valid solids / ERC-clean schematics with the intended netlists | mechanical, thermal, EMC, electrical or security adequacy (all tagged `DRAFT_REQUIRES_EE_ME_AND_SECURITY_LAB_REVIEW`) |

Nothing here is tapeout-ready, nation-state tamper-proof or physically verified.

## 3. Caveats carried from the source documents (MIRI)

1. **Confidential computing is single-GPU and not designed for this adversary.** "TEEs on NVIDIA H100s
   (called 'Confidential Computing') currently only work on single-GPU setups"; "NVIDIA's Confidential
   Computing is not designed to be secure against advanced physical threats … current AI chips have not
   undergone the high degree of real-world testing necessary" (MIRI p. 40; also p. 70: "the adversarial
   robustness of current implementations is unclear, so new AI chips could be needed"). Consequence here:
   `hwgov.tee_chain` models the *protocol* a multi-GPU training → evaluation → deployment chain needs (every
   device attested, bound into one Merkle root, nonce-fresh, revocation-aware); it uses a simulated vendor
   root and has not been validated against real attestation reports, and no current product is assumed to
   satisfy it against an OC5-level adversary.
2. **Inference-only chips can be repurposed.** "A highly competent adversary could likely find ways to
   bypass this limitation, such as offloading certain operations to other chips or approximating the
   necessary training operations" (MIRI p. 138). The AWIC design responds structurally — no generic
   matmul command, weights authenticated against a pinned hash, attention operands never writable or
   readable from outside, egress limited to sampled tokens (formal properties + GEMM-laundering auditor) —
   and `hwgov.awic.residual_capacity` bounds what remains through the token interface (zeroth-order /
   output-only training). Offloading to *other* chips is countered only by the interconnect limits and the
   workload signatures, both of which have their own assumptions below; a physical audit of a realised
   chip is still required (HP §6.4.4: "doing so would require a physical audit of a realized system").
3. **No co-location.** Power-based verification "would be ineffective if there were power-hungry non-AI
   workloads happening in the same data center", and inspection is much harder inside military facilities
   (MIRI p. 54). `hwgov.telemetry.reconcile` assumes a dedicated AI data centre with a declared, small
   non-AI base load; its test shows the sensitivity floor explicitly (a hidden load below the tolerance —
   about 1 % of the facility in the example — is not detected).
4. **Multi-GPU TEE gaps** (MIRI p. 70) — see item 1; the training-transcript and TEE-chain checks therefore
   assume device keys come from a trusted registry, not from the prover.
5. **Supply-chain backdoors.** For a mutually trusted data centre "there needs to be confidence that none
   of the many actors along the chip supply chain … have introduced vulnerabilities" (MIRI p. 136). Nothing
   in this repository addresses hardware backdoors in third-party silicon; the open RTL here is meant to be
   inspectable, but fabrication, packaging and the secure processor would all need independent assurance.
6. **Workload classification is spoofable without code access.** Training "20% slower in order to look like
   inference" defeats generic classifiers (MIRI p. 27/36); the telemetry module therefore matches against
   *per-approved-workload baselines recorded during temporary code access*, flags anything outside them, and
   shows (test) that a staggered start defeats the start-up ramp detector as MIRI predicts (p. 91).

## 4. Component assumptions

| Component | Assumes | If the assumption fails |
|---|---|---|
| AWIC (`rtl/awic`) | SHA-256/HMAC cores and the weight-auth FSM are fabricated as verified; the session key reaches the AWIC only over the in-enclosure bus; production dies are built without `AWIC_DFT_BUILD`; no probing / fault injection | weight substitution or ticket forgery becomes possible; GEMM-laundering guarantees no longer follow from the RTL proofs |
| HWIC generator (`hwgov.msic`) | the generated netlist is what is fabricated (deterministic generation is checked; the fab flow is not) | weights could differ from the whitelisted digest |
| GEMM-laundering auditor | correct `hwgov_class` tagging of operand/result/weight state; RTL-level dataflow is representative | untagged channels or post-synthesis changes escape the rules |
| FlexHEG RTL + firmware | tamper sensors detect the modelled events; battery-backed zeroization completes; PUF responses are stable and unique (simulated here — needs lab characterisation); a secure monotonic clock; treaty quorum keys are not all compromised | keys survive tamper; licences / heartbeats can be bypassed |
| Pod limiter RTL | sits inside the FlexHEG boundary on every external link; configuration comes from the trusted secure processor; `win_auth` is raised only after the firmware verifies a quorum-signed WIN1 ticket for *this* pod | bandwidth caps or windows can be widened by the operator |
| Software gateway (`netgw/`) | host is honest | **not a security boundary against host root** (defence in depth / interim only); the eBPF object is `[UNEXECUTED_OFFLINE]` |
| Router / tap / recomputation | router is internationally operated; enclave keys are sealed and attested (modelled, not implemented); the tap head is published before the epoch beacon's commit phase opens; at least one beacon party is honest | sampling becomes predictable; verdicts become forgeable |
| Transparency exporter | it is the only egress from the R&D boundary; its key is held in tamper-resistant hardware | exfiltration bypasses the 1 MB/s cap |
| Telemetry signatures | baselines recorded while inspectors verify the code; telemetry is authentic (FlexHEG-signed); synthetic results are re-calibrated on real measurements | spoofed telemetry or uncalibrated thresholds |
| Location attestation | device key not extractable; anchors honest with accurate clocks; `v_max` = vacuum light speed | a remote device could proxy through a key-holding accomplice |
| Fab attestation | tool monitoring modules and their keys are trustworthy; inspectors recognise illicit dies with the assumed probability (0.25 in HP's example) | diversion below the sampling resolution goes unnoticed |
| Compute ledger | discount factors, stocks and thresholds are the HP scenario's negotiated estimates | certification inherits the estimates' error (carried as intervals) |
| Training transcripts | chip keys come from the FlexHEG registry; the trusted data centre re-runs segments faithfully; Proof-of-Learning robustness against crafted "spoof" transcripts is an open problem (MIRI p. 85) | split runs or forged transcripts could pass |
| TEE chain | simulated vendor root and device keys | see §3 item 1 |

## 5. Residual risks recorded by the red-team pass

The Gate 3 pass logged 17 findings (`reports/redteam_findings.md`); 13 were fixed with regression tests.
The residual items, which no code change in this repository removes, are:

* **RT-08 — subliminal channel in sealed responses.** The serving cluster chooses each response's content
  key, nonces and ephemeral key; roughly 100 bytes per response are indistinguishable from randomness to
  any verifier. After the RT-02 fix (exact ciphertext length and recipient set enforced by the router) the
  covert rate is bounded by request rate × ~100 B. Reducing it further needs a protocol change (e.g.
  verifier-derived nonces and keys) or inspection of the cluster itself.
* **RT-09 (bottleneck part) — ordering of sampling.** The router tap's audit rounds are now
  cryptographically bound to the published tap head; the bottleneck service's report sampling still
  relies on the reports being fixed before its beacon round opens.
* **RT-10 — metering after licence expiry.** Usage reported between licence expiry and the next `tick` is
  still metered; the accelerator interlock is evaluated live, so this cannot keep the accelerator running.
* **RT-11 — data-order sampling bias** of at most n / 2^64 per draw.
* **Everything in §3 and §4** — in particular that physical tamper resistance, PUF behaviour, side-channel
  leakage, fault injection, the TEEs and the enclave are assumptions or simulations here, not results.

## 6. Out of scope

Offensive tooling, exploit payloads against external systems, side-channel key-extraction attacks and any
biological or bio-resilience agent design are excluded by design. Side-channel and telemetry work here is
limited to defensive workload classification and anomaly detection over aggregate signals. FLI Annex A risk
categories (CBRN, cyber, loss of control, epistemic manipulation) and PAI Supplement C activity tags appear
only as administrative policy, classification and revocation flags.

---

## 7. Extensions A–D (FLI Draft Articles, MIRI26, Pacing AI / VCAD)

### 7.1 Adversary, unchanged and extended

The §1 adversary stands: a treaty party (or a company backed by its leadership) that controls the data
centre, every host and the scheduler. The Pacing AI material adds a second, weaker profile that the VCAD
error budgets are computed for: **Scenario 1** ("plausibly deniable" — no lies to auditors, at most a few
rogue employees) and **Scenario 2** (a leadership-backed conspiracy of up to ~30 people that lies to auditors
and tampers with logs) (PAI Supplement A; `specs/vcad_attacks.json`). Neither profile includes large-scale
fraud by thousands of employees, or a state that physically opens enclosures: the VCAD numbers say nothing
about those.

### 7.2 MIRI caveats that apply unchanged to the extensions

* **Physical attacks.** The cycle-lease gate, the tamper fuse, the telemetry meters and `op_limits_gate` are
  RTL proved or simulated *as RTL*. MIRI's caveat that current chips are not designed to resist "advanced
  physical threats" and its OC5 adversary with physical access (MIRI pp. 11, 40) apply in full: nothing here
  shows the enclosure, the sensors, the fuse or the guarantee processor survive probing, glitching, laser
  fault injection or package substitution. The fuse is an environment model in both the proofs and the
  simulations (`fuse_sense` fed back from `tamper_fuse_burn`), not a characterised device.
* **Multi-GPU TEE gaps.** Confidential computing "only work[s] on single-GPU setups" (MIRI p. 40, p. 70).
  The tier-5 disclosure path assumes per-chip receipts countersigned by registered chips; it does not
  assume, and nothing here provides, an attested multi-GPU TEE. A cluster-level claim is only as good as the
  per-chip receipts and the chip registry together.
* **Workload classification is spoofable without code access** (MIRI p. 27/36). This is exactly the
  semantic half of the demarcation below: silicon meters *declared* classes.

### 7.3 Hardware vs semantic demarcation (ARCHITECTURE §11)

Silicon and firmware **enforce or measure**: authorized cycles per lease (exact stall, chip binding, no
replay), per-declared-class quotas and masks, active / whole-chip-idle / stalled cycles, the cleared
checkpoint digest, the tamper response, the power-off state and FLOP/memory/precision caps. Software
classifiers and institutions **decide**: whether a declared class is truthful, whether a workload is
capabilities work (Supplement C), whether a checkpoint is old enough (registry timestamps), KYC, ZDR
screening, certificates, suspensions, tax and the policy values of every cap. A truthful-looking hardware
receipt for a mislabelled workload is the central residual risk of the whole design; it is what the
Supplement B measures, re-classification, canaries and sampling exist for, and their combined error is the
explicit budget in `hwgov.vcad.auditing` (published robust Scenario 2: ~6 % of total compute, which is above
AIF's ~5 % target).

### 7.4 Component assumptions (extensions)

| Component | Assumes | If the assumption fails |
|---|---|---|
| `cycle_auth_gate` / `cycle_lease_core` | `K_gate` reaches the key register only over the in-enclosure bus before `key_lock`; the guarantee processor writes its *persisted* floors (replay high-water mark ≥ every ID it ever accepted, ruleset floor) after every reset — the gate refuses to lock until *some* floor is written, but cannot judge its value; `chip_id_i`, `profile_cfg`, `mode_cfg` are fused straps; `aon_rst_n` is asserted only at battery connection (the always-on tamper latch) | a host that can write the key register or the floor bus could forge or replay leases; a domain that can pulse `aon_rst_n` could clear a tamper latch before the fuse burns |
| Guarantee-processor lease store (`nvstore`) | non-volatile, inside the secure boundary and rollback-protected (e.g. bound to a monotonic counter), with atomic commits; the secure clock never runs backwards (it bricks otherwise) and is close to the authority's clock for `not_after` | restoring an old record would re-enable consumed leases and lift suspensions; a slow secure clock extends lease validity |
| `acg1_receiver` | the HMAC engine meets the interface contract the receiver proof assumes (start restarts it; `done` only after the last byte of the current computation; tag zero until done) — checked against `hmac_sha256` by co-simulation, not formally | a stale or premature `done` could make the receiver compare against the wrong value (the non-zero-tag check still refuses the all-zero output of a busy engine) |
| Suspension line (`suspend_req`) | it is unauthenticated **by design** (fail-safe: it can only stop compute) | an attacker who can assert it causes a denial of service, never extra compute |
| Workload-class declaration (`wl_class`, `wl_valid`) | supplied by the scheduler, i.e. by the adversary | quotas and meters apply to the *declared* class; mislabelling is caught only by the semantic layer (§7.3) |
| Deployment-lag checkpoint (`wl_ckpt_digest`) | produced by the weight-authentication unit (for the AWIC: its pinned digest); one cleared checkpoint per lease | a chip without an authenticated-weight path cannot bind work to a checkpoint; a lease clears exactly one model |
| `vcad_meter` / `vcad_hw_telemetry` | `core_busy` and `exec_en` reflect the datapath; `K_tel` is per-boot and enclosure-internal | idle could be credited for busy silicon only if `core_busy` lies (a design / fab assumption) |
| `op_limits_gate` | sits on every operation path; `resume_req` is raised only after a verified resume order for this facility that is at most `resume_order_max_age_seconds` old; the power-off latch's `aon_rst_n` is asserted only at battery connection | caps or the power-off state could be bypassed by an unmetered path; a stale or foreign order cannot lift the state |
| Digital perimeter | the air gap and the passive tap are physical and trustworthy; gateway identity keys are in hardware | traffic could bypass the gateways without appearing on the tap |
| Auditor log, canaries | the auditor's keys and secrets are not available to the company; canaries are indistinguishable from ordinary jobs | logs could be rewritten consistently; canaries could be recognised and logged honestly while other work is not |
| ZDR gate | the pre-serve classifier sees every ZDR request; the reference rule classifier is only as good as the serving stack's feature extraction | capabilities use through ZDR is not refused or billed |
| Randomness beacon (sampling) | published after the period closes and not influenced by the company; the company's population commitment for the period is published (and anchored by the verifier) *before* the beacon pulse; the verifier anchors the company identity | samples could be steered to favourable projects (Gate 3 finding 7 showed grinding through the name and a late population before these anchors) |
| Verifier anchors (`TrustAnchors`) | registered chips with their opening receipts (commissioning or previous closing), conversion ratios, the audit scenario, officer / auditor keys and beacon values are obtained independently of the disclosure | a verifier that copied any of these from the disclosure would let the prover choose them (finding 6) |
| ZK ledger (`hwgov.vcad.zk`) | discrete log is hard on edwards25519; SHA-512 behaves as a random oracle (Fiat-Shamir); the prover's implementation is not side-channel hardened (Python integers, not constant-time) | openings could be forged (soundness) or the prover's blinding factors leak to a co-located observer (hiding) |
| Whitelist verifier | the submitted code is the code that runs (inspectors, supervised data access, reruns); the allowlist names only functions whose behaviour is known | static analysis of one file says nothing about what actually executes; an allowlisted function with hidden side effects is a gap in the list, not in the checker |
| Authorization server | issuer keys are held by the State / Agency / quorum parties; certificate, tax and disclosure inputs are authentic; the registry's device IDs come from provisioning-time attestation; its clock is the clock `not_after` is checked against | leases could be issued to ineligible providers or for the wrong chip |
| Policy parameters | the PAI / AIF / MIRI numbers are *estimates* and choices (`specs/vcad_policy_params.json` records which) | error budgets and pacing results inherit their uncertainty |

### 7.5 Residual risks specific to the extensions

* **Declared-class trust.** Silicon cannot tell capabilities R&D from inference (§7.3).
* **Replay across power cycles** rests on the guarantee processor's rollback-protected store and its restore
  of the gate floors. The gate enforces that a floor *is* restored (it will not lock otherwise) and the
  formal proof shows non-replay across any number of resets *given* a floor at least the highest ID ever
  accepted; it cannot check the value itself. The store's physical anti-rollback binding is a lab item.
* **The running lease is lost on a power cycle** (fail closed): an operator must request a fresh lease after
  every power cycle; unused leases die at `not_after` (two renewal periods by default) or at the next
  suspension order.
* **Lease validity is wall-clock based** on the guarantee processor's secure clock; a fast-running secure
  clock only shortens validity, a slow one would lengthen it within the drift the clock source allows.
* **Gate 3 (red-team) residuals**: the receiver proof abstracts the HMAC engine behind an interface contract
  (checked by co-simulation, not formally, against `hmac_sha256`); the whitelist verifier is a heuristic
  (fail-closed, but its allowlist is only as good as the CTB's list); the tier-5 checks are only as good as
  the verifier's anchors (§7.4).
* **One cleared checkpoint per lease**: internal work on two different lag-cleared models needs two leases.
* **Unauthenticated fail-safe lines** (`suspend_req`, `power_off_req`) are denial-of-service vectors by
  design.
* **Estimate-based budgets**: the reproduced Supplement A/B tables are the source's expert estimates, not
  measurements; the robust Scenario 2 bound (~6 %) exceeds the ~5 % target.
* **Simulation-only perimeter**: the gateway protocol and three-way reconciliation are software; the
  physical perimeter is a lab item (FOUNDRY_AND_LAB_HANDOFF.md).
* **Static whitelist checks** bound, but do not prove, run-time behaviour.
* **Gated-clock simulation**: the AWIC behind the lease is simulated with CXXRTL using one extra evaluation
  per edge (`derived_clock_levels = 1`) to propagate the derived clock. This relies on CXXRTL's evaluation
  order (if `gclk` became a buffered or registered net the edge could be sampled late), and it cannot reveal
  clock-gating timing hazards; clock-gating timing in silicon (ICG cell, skew) is not modelled.
* **Always-on domains** (the tamper latch in `cycle_lease_core`, the power-off latch in `op_limits_gate`) are
  modelled as flops on a separate reset that is asserted once; the battery, its supervision and the
  domain's isolation from the functional reset tree are physical-design items.

---

## 8. Extensions E–I

### 8.1 Adversary additions

The §1 / §7.1 adversary stands. Extension E makes one capability explicit and proves the boundary against it: the
host (root on the node, the scheduler, any driver) controls **every MMIO write** (any address, including the
addresses a careless design would map to privileged state), the **raw datapath issue** port, **clock enables** of
the datapath, the memory controller and the logger, the node's **warm reset** and **partial resets** of the
memory controller and the logger. It does not control the guarantee processor's in-enclosure buses (key, floors,
ACG1 stream, memory ownership, active-tenant tag, egress enable), the sensors, the gate's own clock or the
always-on domain.

### 8.2 Component assumptions (Extension E)

| Component | Assumes | If the assumption fails |
|---|---|---|
| `gov_compose_top` trust split | the gp_* ports are wired only to the guarantee processor; the gate's clock is not host-gateable and the datapath clock is derived from it | a host that drives gp_* could load keys, assign memory or enable egress; a host that could stop the gate's clock while the datapath runs could execute uncharged operations |
| Guaranteeable Memory | every path to the array goes through the controller (no side port, no DMA around it); the owner tag register is written only by the guarantee processor | data could be read or written around the ownership check |
| Memory zeroization | a word written with zero holds zero (no remanence in the modelled array) | data remanence in real DRAM / SRAM cells is a physical item: a sweep is a logical erase |
| Network logger | it is the only egress path of the node; the auditor-held log is append-only and outside the host's control | frames could leave unlogged; records could be dropped after logging |
| Contract layer | the Lean and SMT machines abstract the RTL faithfully at contract level; there is no mechanised refinement proof between them and the RTL (the RTL is checked against the same clauses by SymbiYosys) | a discrepancy between the abstract machine and the RTL would leave a Lean / SMT theorem true of the model but not of the hardware; the SBY proofs on the RTL are the backstop |
| Composed SBY proof | the gate is its port contract (proved of the real core, transferred to the gate's ports by straight wiring, both checked); the receiver's MAC check (proved separately, RX.G1) and HMAC unforgeability; the telemetry is an observer (checked structurally) | a gate edit that broke a contract clause fails `cycle_lease_core:prove`, and one that inserted logic between core and gate ports fails the wiring check; see RX.A1; a telemetry signal feeding back into control would not be covered by the composed proof |
| Fault-shadow hardening | a fault corrupts at most one of a register and its complement shadow in a cycle | two coordinated faults (register and shadow consistently) are not detected; laser / EM attacks of that precision are a lab item |

### 8.3 Residual risks specific to Extension E

* **Logical erase only.** Zeroization writes zeros through the controller; it says nothing about analog
  remanence, cold-boot attacks or a memory die read out-of-band.
* **Declared class.** The workload-declaration register is the one sanctioned host route into the gate: a host
  that declares inference while training is charged to the inference class (the semantic problem of §7.3, and the
  target of Extension F's power-residual detector).
* **Reduced formal parameters.** The memory controller and logger are proved at small sizes (NREG 2, WORDS 2–4,
  MAXLEN 2–4); their properties are per region and per byte position, so the reduction loses only index-width
  corner cases, which the randomized co-simulation at production sizes exercises.
* **Unauthenticated fail-safe lines** (`suspend_req`, `tamper_trip`, resets) remain denial-of-service vectors by
  design: they can only stop compute.
* **Host-held clock enables after a tamper.** Tamper blocks memory grants and read data, and the logger's egress,
  logging and intake, combinationally. Clearing (the memory sweep, the logger's buffer) needs an enabled clock
  edge, and the host controls the enables. A host that holds them low leaves the data in the array and the frame
  in the logger's registers, unreadable through the blocks, until the first enabled edge. Reading them some
  other way is the physical remanence problem above.
* **Abstract results that hold by construction.** The Lean / SMT MMIO non-interference theorem is a one-step
  statement about a system model whose gate reads only the warm reset from the host; it checks the model's
  wiring, while the RTL's wiring is checked by the structural path search and the composed SymbiYosys proof.
  GATE.Gd has Lean / SMT evidence for its quota clause only; its mask and deployment-lag clauses rest on the
  SymbiYosys proof of the RTL (ARCHITECTURE §17.6).

### 8.4 Extension F — counters, power and covert training `[CALIBRATED_SIMULATION_ONLY]`

**Adversary addition.** The operator chooses the instruction stream and the declared workload class, and may
run work the tile's counters do not see on the same supply rail: an unmetered die, or a hidden accelerator.
The operator cannot forge ACT1 receipts, since K_tel never leaves the enclosure and the counters are hardware.
The operator also cannot alter the rail meter.

| Component | Assumes | If the assumption fails |
|---|---|---|
| ACT1 receipts | K_tel secrecy and HMAC unforgeability; the receipt unit snapshots the counters it is wired to, and its `authorization_id` input carries the gate's current lease ID | forged counters would make the residual meaningless. A window is two consecutive receipts (sequence + 1) of one chip under one authorization, so a replayed, reordered or withheld receipt is refused. ACT1 has no reset epoch: `receipt_seq` restarts at a warm reset, and a window across a reset is refused only because the reset ends the lease and the next lease has a new ID. If the authorization input were not the gate's lease ID, receipts from before and after a reset could pair up; the auditor's own request schedule is what shows a stretch of time with no receipts |
| Rail meter | it measures all the energy of the chip's supply and is bound to the same cycles as the receipts | energy drawn from an unmetered rail escapes the residual detector |
| Auditor windows | the auditor chooses when receipts are taken, in windows of the length the tolerance was calibrated on | a window of another length is refused as a violation; in a longer one, hidden work would be diluted below the tolerance |
| Power model | the generic-cell capacitances and the zero-delay activity represent the design's energy up to a calibration | a real chip needs its own calibration (silicon-measured rail energy against the same counters); the coefficients here are simulation-only |
| Class envelopes | the auditor has representative reference runs of every class that is not quota-gated and may be declared | an unusual but honest workload could exceed an envelope (a false positive, resolved by audit); a training job diluted to inference-like ratios stays inside, paying in throughput; a declared class without reference runs cannot be checked and is a violation (fail closed), so missing reference runs cost the operator, not the auditor |

**Residual risks.**

* **Dilution.** Interleaving training with enough inference-like work keeps the counter ratios inside the
  envelopes. The residual stays honest in that case, so it gives no signal either. What remains bounded is the
  undeclared training *throughput*, not its existence.
* **Below-tolerance hiding.** A hidden load smaller than the residual tolerance (6 % of the window's energy
  here) is not flagged in a single window, and hidden work spread thinly enough to stay below it in every
  auditor window is not flagged at all. The fixed window length only stops the operator from choosing longer
  windows. The tolerance comes from the model's training error and shrinks with a better calibration.
* **Calibration transfer.** Coefficients fitted on this tile and power model say nothing about another design.
  Every design and process needs its own calibration set.

### 8.5 Extension G — verification-native tile, architecture-agnostic CCC, hardware-R&D laundering

**Adversary additions.** Three new ways to slip out of the existing accounting:
* **Nondeterministic execution.** The operator runs inference in a nondeterministic order and claims any
  divergence from a recomputation is floating-point noise.
* **Non-GPU form factors.** The operator builds or buys accelerators that declare no MAC units, split compute
  across many mature-node dies, or are marketed as something other than AI chips.
* **Relabelled hardware R&D.** The operator relabels AI-driven hardware design (an EDA agent swarm) as narrow
  product work.

A co-tenant on a shared tile tries to read or influence another tenant's computation through the tile's state.

| Component | Assumes | If the assumption fails |
|---|---|---|
| Fixed-order mode | the mode register is written only by the guarantee processor; the committed operand stream (weights, scales, activations) is what ran | a host that could select NONDET would only lose bit-exactness (DiFR still applies); a stream that was not committed cannot be recomputed |
| DiFR bound | the tile adds correctly rounded binary32 within the normal range (true for its operand ranges); the committed terms are the real ones | outside the normal range (subnormals, overflow) the bound would not hold; the units flush / saturate, which the tile's ranges never reach |
| Tenant isolation | the active-tenant register and memory ownership are driven only by the guarantee processor; Guaranteeable Memory is the tile's only memory | a host that could write the tenant register could switch tenants, but every switch wipes the tile (it cannot carry state across) |
| Effective TPP | the auditor can run the reference kernels on the part, and the measured throughput is not sandbagged below the declaration | a part that hides throughput from the measurement is still bounded below by its declaration and by inspection; this code cannot see a deliberately throttled audit run |
| AI-chip bounds | the floor and the reticle / power density bounds are agreed parameters | a different agreement changes which parts count; the parameters are in `specs/ccc_agnostic.json` |
| Hardware-R&D classification | activity tags are declared honestly or checked by independent re-classification; an open-verification registration is public and checkable | a mislabelled swarm is caught only by re-classification or audit (attack 7); the silicon still charges whatever it runs to the declared class |

**Residual risks.**

* **Sub-rounding tampering.** A weight change whose effect on every output stays below the rounding bound
  cannot be detected from outputs, in DiFR mode or otherwise. Bit-exact mode closes this: any change to a
  committed operand changes the digest unless it is an exact no-op.
* **Linkage of measurements to deployed parts.** A measured MAC-equivalent rate describes the sample the
  auditor ran. Binding it to every shipped part (same die, same firmware limits) is an inspection item.
* **Registration theatre.** An open-verification registration that is public but not actually replayed by
  anyone exempts real capabilities work. The exemption requires the bit-exact replay to be possible; whether it
  is performed is an audit-policy question.

### 8.6 Extension H — synthesis, overhead and zero-knowledge disclosures

**Adversary additions.** Two new attackers:
* **A malicious or careless synthesis flow.** An EDA tool, a script or an insider at the design house strips or
  alters governance logic between the RTL and the netlist, or plants a trigger-activated trojan, possibly inside
  an arithmetic block (the SHA-256 core of the lease MAC).
* **An operator who wants to hide fleet details.** The operator wants to publish per-period disclosures without
  revealing per-chip, per-tenant or per-workload numbers, and would like to over-claim compliance.

| Component | Assumes | If the assumption fails |
|---|---|---|
| Equivalence check | the netlist checked is the netlist taped out (the GDS is derived from it, and a later step such as placement, scan insertion or an ECO is checked again) | a change after the checked netlist (an ECO, scan insertion, a mask edit) is outside this proof; it needs its own equivalence check and foundry-side controls |
| Name-based pairing | RTL register names survive synthesis (they do with this recipe; narrowed wires are split into bits, merged registers pair with the shared flip-flop; every output port is always paired) | a flow that renamed registers would leave pairs missing, and `equiv_induct` could then fail on an equivalent design: a false alarm, never a false pass |
| Compositional split | the leaf netlist shared by the block proof is the one proven against the leaf's RTL | enforced by construction: both proofs read the leaf from the same synthesized file |
| Start of the induction | the resets are free inputs of the inductive step, so a paired register whose reset value differed would fail the step with reset asserted; what is not proven is the state before the first reset, arbitrary on both sides, checked by co-simulation from reset (every output, 2,000 random cycles) | a register without a reset could start differently in RTL and netlist; it is undefined at power-up in both, and the co-simulation compares every output from reset on |
| Clock pins | every flip-flop of a governance netlist is clocked by its module's `clk` on the rising edge, and nothing else holds state; checked structurally before every proof, because Yosys' SAT model ignores clock pins | a flip-flop moved to another clock would pass the SAT proof; the structural check rejects it (checklist #27 plants one). A design with several clocks or gated clocks inside a block would need a clock-aware equivalence tool |
| ZK receipts | the chip's secure processor commits to its true meter deltas and signs them; Ed25519 attestation keys stay in the enclosure | a compromised issuer can commit to anything: the ZK layer proves arithmetic over what the chips signed, not that the chips are honest (that is §1–§7) |
| ZK soundness | discrete log in Ristretto255 is hard, `H` has no known discrete log to `G` (hash-to-group), and SHA-512 behaves as a random oracle | a broken assumption breaks binding or soundness; the implementation is a prototype needing a cryptographic audit |
| ZK hiding | the issuers' and the prover's DRBG seeds stay secret and SHA-512 in counter mode is pseudorandom (the blindings come from that DRBG, standing in for a TRNG) | the commitments hide only computationally; a leaked seed opens every commitment drawn from it |

**Residual risks.**

* **Below the netlist.** Generic gates are not a cell library. Placement, clock-tree and scan insertion, and the
  mask itself are not checked here (`[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]`).
* **Linkage leakage in Statement 2.** Which notarised checkpoint record each execution references is public.
  The record's digest and epoch stay hidden, but repeated references are visible.
* **Counts are public.** The number of chips, and per chip the number of internal R&D executions in a period,
  are disclosed; they are needed for completeness.
* **Prover side channels.** The range prover selects every bit-dependent value with a constant-time select and
  never branches on a secret bit (checked at source level). The compiled prover's timing, cache and power
  behaviour are not measured. The prover runs on the operator's own machines, where the secrets already are.
* **Overhead figures.** Of the five governance blocks in the overhead table, the gate and the telemetry are the
  equivalence-proven netlists; Guaranteeable Memory, the logger and the ACT1 receipt unit are synthesized the
  same way but not equivalence-checked.

### 8.7 Extension I — faults, side channels, the multi-cluster drill

**Adversary additions.**
* **Single-fault glitching.** Glitching of one flip-flop at a time: laser, EM or voltage, on a powered chip.
* **Glitched resets.** Partial resets and reset glitches.
* **Timing measurement.** Timing measurement of the firmware's and the gate's secret-dependent operations.

**Single faults in the registers without a shadow.** The gate state, the remaining cycles, the quota and the
tamper latch have complement shadows (ARCHITECTURE §17.5); a single fault in them is detected in the cycle it
happens (the 264-bit campaign of checklist #22). The registers below have no shadow, so a single fault in them
is not detected. Compute still needs the protected AUTH state and a non-zero protected counter, so none of them
can extend a lease's cycles or quota by itself. Analysed by reading the RTL (`cycle_lease_core.sv`,
`auth_replay_window.sv`, `cycle_auth_gate.sv`), not by fault simulation:

| Register | What one fault can do | Effect |
|---|---|---|
| replay window (`hwm_q` and its bitmap) | lower the high-water mark, or clear one bitmap bit | every ID above the lowered mark (or the one cleared) reads as fresh: an earlier ACG1 lease message whose ruleset is not below the floor can be accepted again and grant its cycles and quota a second time. The host relays these messages, so it holds every one. This is the most consequential single fault; the replayed lease then reports its old ID in every receipt, which this repository's auditor does not cross-check against the issuance record |
| `mask_q` | enable or disable one class for the rest of the lease | a class the lease did not grant can run until the lease ends; a quota-gated class still needs the protected quota and consumes it |
| `lag_q` | change the checkpoint policy | INTERNAL (1) or UNIFORM (2) becomes NONE (0) with one flip: lagged classes then run without the cleared-checkpoint match for the rest of the lease; an undefined value fails closed |
| `ckpt_q` | change the cleared checkpoint digest | honest checkpoints stop matching (fails closed); making another checkpoint match would need a second preimage of the digest |
| `ruleset_q` | lower or raise the ruleset floor | lowered: an unredeemed lease signed under an older ruleset becomes acceptable; raised: valid leases are refused (fails closed) |
| `auth_q` | change the lease ID that receipts carry | the auditor refuses the window across the change (receipts under different authorizations), so the fault shows as a broken receipt chain |
| `suspended_q` | set or clear the reported suspension | status only: a suspension zeroes the protected state and counters, so compute still needs a fresh lease; the `suspended` output can be wrong until the next lease or suspension |
| `floor_loaded_q` | set the flag before the firmware restores the persisted floors | none while the firmware restores the floors before it locks the gate (it does); only together with a firmware that skips the restore could an old lease be accepted after a reset |
| gate key (`key_q`) | flip a key bit | every lease MAC fails (fails closed); the flipped key is as unknown to the operator as the original |

Shadowing the replay window, the mask and the lag policy is the obvious next hardening step: 144 more
flip-flops (a 64-bit mark, a 64-ID bitmap, the 8-bit mask and lag) plus their comparators. Not done here.

**Residual risks.**

* **Two coordinated faults.** A register and its shadow corrupted consistently, to any non-zero value, are not
  detected.
* **Microbenchmarks are not a proof.** The dudect-style check bounds measurable timing differences on this host.
  The target processor's caches, pipelines and power side channels are a lab item (constant-power and EM
  analysis, `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]`).
* **The drill is a simulation.** Three RTL gates under their firmware, synthetic workloads and a simulated
  rail. It shows the chain of evidence and actions works end to end. It does not show operational timeliness or
  organisational response.
