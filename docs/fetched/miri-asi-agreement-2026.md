# MIRI26 — An International Agreement to Prevent the Premature Creation of ASI (structured extraction)

Source: `MIRI26` — A. Scher, D. Abecassis, P. Barnett, B. Abeyta, arXiv:2511.10783 **v3** (8 May 2026), read
from arXiv's HTML rendering (https://arxiv.org/html/2511.10783v3, SHA-256 `6623188c…5794`, fetched
2026-11-19T16:20:50Z). The PDF is not in `docs/`. Citations are by Article and paragraph (the HTML has no page
numbers). Paraphrased; numbers exact.

## Article II — definitions used by the code

| ¶ | Term | Content (paraphrase; numbers exact) | Used in |
|---|---|---|---|
| II.4 | FLOP | counted as FP16-equivalent operations **or** total operations in the format used, **whichever is higher** | `hwgov.treaty.flop_tiers.counted_flop` |
| II.5 | Training run | any parameter optimisation (pre-training, fine-tuning, RL, parameter-updating hyper-parameter search, self-play / curricula) | tier classifier |
| II.7 | Post-training | training after pre-training; **any training of an AI created before entry into force is post-training** | tier classifier |
| II.8 | Strict Threshold | **10^24 FLOP** — training above it prohibited | `STRICT_THRESHOLD` |
| II.9 | Strict Post-training Threshold | **10^23 FLOP** — post-training above it prohibited | `STRICT_POST_TRAINING_THRESHOLD` |
| II.10 | Monitored Threshold | **10^22 FLOP** — training above it monitored | `MONITORED_THRESHOLD` |
| II.11 | Advanced computer chips | ≤ 28 nm process node | registry |
| II.15 | H100-equivalent | one NVIDIA H100 SXM: **989 TFLOP/s FP16**, or **TPP 15,824 TFLOP-bit/s**, `TPP = 2 × non-sparse MacTOPS × (bit length of the multiply input)` | `hwgov.treaty.ccc` |
| II.16 | Covered chip cluster (CCC) | any set of AI chips or networked cluster with aggregate effective computing capacity **or** accelerator memory **greater than 16 H100e**. *Networked* = physically co-located, **or** inter-node aggregate bandwidth (sum of bandwidth between distinct hosts/chassis) **> 25 Gbit/s**, **or** networked to perform workloads together. 16 H100s = 15,824 TFLOP/s = **TPP 253,184** (sum of per-chip TPP); accelerator memory **1,280 GB**. Examples: GB200 NVL72; three 8-way H100 HGX servers in one building; CloudMatrix 384; a 32-chip TPUv6e pod; every supercomputer | `hwgov.treaty.ccc` |
| II.20 | AI Technique Whitelist | CTB-maintained list of approved methods; runs above the Monitored Threshold may only use listed techniques | `hwgov.treaty.whitelist` |

Notes on II: 25 Gbit/s between chassis is above non-datacenter internet links; > 16 H100e is rare for
individuals; the memory criterion targets illicit distributed training.

## Article IV — AI training

* IV.1 ban on training above the Strict Threshold and post-training above the Strict Post-training Threshold;
  (a) CTB may modify thresholds.
* IV.2 runs above the Monitored Threshold: report **before initiation** with all training code, all training
  data and a FLOP estimate; supervised CTB data access; CTB pre-approves a set of small mid-run
  modifications; (b) **explicit written approval by inspectors representing the U.S. and the PRC, physically
  present**, either may withhold; inspectors verify the code uses only Whitelist techniques; (c) no removal of
  storage/data; (d) checkpoints on request; (e) CTB pause orders; (f) information sharing; (g) discovered
  over-threshold runs reported and halted, resume only with CTB approval.
* IV.3 below the Monitored Threshold: no oversight or approval. IV.4 CTB carve-outs (subject to Executive
  Council veto). IV.5 the Whitelist.
* Notes: a 10^22 FLOP run on 16 H100s ≈ one week (FP8, 50 % utilisation: 7.3 days).

## Article V — chip consolidation

* V.2 sub-CCC stockpiles (≤ 16 H100e) may stay outside declared facilities unless aggregated/networked into a
  CCC, rotated to defeat monitoring, or used for prohibited training.
* V.3 within **120 days** locate, inventory and consolidate all CCCs into declared facilities; no
  disaggregation to evade the CCC definition.
* V.5 register within **120 days**: location, type, quantity, serial or other unique IDs where available, and
  associated interconnects; updated register **at least every 90 days**.
* V.6 advance notice **≥ 14 days** before any planned domestic or international transfer; CTB approval before
  the transfer proceeds; inspectors may observe; emergency transfers for safety/security notify CTB and
  Executive Council **as soon as practicable** and the CTB verifies afterwards.
* V.7 decommissioned chips remain "functional" until CTB-certified destruction, recorded in a **destruction
  certificate**; salvage/resale only if expressly authorised.

## Article VII — chip-use verification

* VII.1 continuous on-site verification (inspectors; tamper-proof cameras; power/thermal/network
  measurements; on-chip mechanisms; operator workload declarations; reruns of declared workloads).
* **VII.3** where the CTB judges verification insufficient, **AI hardware must be powered off and its
  non-operation continually verified** (inspectors or CTB-approved mechanisms) — the *Mandatory Power-Off
  State* in this repository.
* **VII.4** CTB may restrict (a) bandwidth and latency between chips and to the datacenter network, (b) the
  number/rate of FLOP/s or memory bandwidth, (c) the numerical precision of chip operations. **No numeric
  values are given** — all such caps are configuration parameters here.

## Article VIII — restricted research

VIII.1 restricted: (a) general training improvements that significantly increase capabilities or cut compute
needs; (b) distributed training enabling ASI outside monitored facilities or evading Article IV thresholds;
(c) advances in AI-relevant chip fabrication; (d) more performant/efficient AI chip design. VIII.2 permits
application-specific research. VIII.3 controlled vs prohibited classes.

## Articles X, XI, XV (procedural figures)

* X.3 challenge inspections: Executive Council consensus; access **within 24 hours**; at most **20 per year**
  per Party. X.2(d) whistleblower asylum.
* XI.1(a) acknowledge within **36 hours**, clarify within **5 days**.
* XV.2 withdrawal on **12 months'** notice; XV.3(a) remove CCCs to approved control or render permanently
  inoperable; XV.4 withdrawn states remain subject to Article XII.
* **Notes on Article XV** (not Article text): options to make withdrawal harder — *mutual killswitches* in CCCs
  letting either the U.S. or China permanently shut off the other's clusters, or a *multilateral licensing
  regime* with hardware locks that require approval from **multiple parties** to keep operating. This is the
  source of the `MULTI_PARTY_QUORUM` root-of-trust profile.

## Appendix D — locating and consolidating chips

* D.2 data centers housing > 10,000 H100e may convert in place to monitored facilities (tamper-evident
  retrofits); clusters < 1,000 H100e consolidated into a manageable number of secured facilities.
* D.3 power monitoring: **one H100 ≈ 700 W** (comparable to an average American home); facilities with
  hundreds of thousands of chips draw like a small city.
* D.3.1 staged implementation: pre-agreement domestic monitoring of > 1,000 (focus > 10,000); **Day 1 > 10,000
  H100e** (firmware location-tracking update takes effect); **Day 10 > 1,000**; **Day 100 > 100** (clusters
  < 1,000 physically relocated); **Year 2 all CCCs** (tracking 16–100 H100e).
