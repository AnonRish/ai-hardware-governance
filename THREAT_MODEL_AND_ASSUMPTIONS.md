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
limited to defensive workload classification and anomaly detection over aggregate signals.
