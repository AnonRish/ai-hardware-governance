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
