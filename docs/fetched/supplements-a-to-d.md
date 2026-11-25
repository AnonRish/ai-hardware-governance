# PAI — Supplements A–D (structured extraction)

Source: `PAI` (SHA-256 `8614c8cc…d042`). Paraphrased; every number below is the page's. Machine-readable
copies used by the code: `specs/vcad_attacks.json` (A, B), `specs/vcad_policy_params.json` (parameters).

## Supplement A — Attacks & Loopholes (anchor `#supplement-a`)

**Error unit.** "Capabilities-equivalent compute": the share of total compute that, added to the capped
allocation, would help capabilities R&D as much as the attack. Compute obtained by an attack is usually less
useful, so diverted share ÷ penalty (example: 6 % at a 3× penalty = 2 %). Errors are measured relative to a
**20 %** capabilities cap (one possible choice; the cap may need to go lower).

**Violation tiers** (escalating): (1) Goodharting metrics; (2) actively lying; (3) egregious deception;
(4) committing crimes.

**Scenarios.** *Scenario 1 — plausibly deniable*: breaks the spirit (e.g. using non-capabilities compute for
capabilities, contracting external actors) but no lying to auditors, no backdoors, no crimes; a rogue group of
**1–3** employees may attempt egregious deception. *Scenario 2 — leadership-backed conspiracy*: leadership lies
to auditors and has logging tampered with; conspiracy of at most **~30** people.

**Out-of-taxonomy loophole:** growing compute faster (e.g. buying cloud providers) — percentage caps create
this incentive (absolute caps / cap-and-trade avoid it); judged low concern (expensive, slow, visible).

### Attack table (baseline auditing)

| # | Attack (short label) | S1 | S2 | Key derivation figures |
|---|---|---|---|---|
| 1 | Hidden compute (off-books compute) | 1 % | 10 % | share sales fund compute: Q3 compute spend $10B vs ~$2T valuation (200×), so 0.5 % of shares ≈ one quarter's compute; S1 group ~0.04 % equity, sells 40 %/quarter → 0.016 % → 3.2 % of quarterly compute; 1.5× overhead → ~2 %; 2× usefulness discount → 1 %. S2: hard-to-trace supply binds at ~20 % at 2× overhead → 10 %; ~10 complicit researchers to use ~10 % |
| 2 | Fake idle compute | 3 % | 8 % | S1 opportunistic use of fully idle capacity (e.g. overnight) ≈ 3 %. S2: hot spares average ~6 % sandbagged to ~10 % (NVL72 cited as 64 active + 8 standby ≈ 11 %), plus ~4 % opportunistic |
| 3 | Hidden efficiency | 2 % | 18 % | variants: fake workloads, falsified fields (model, CoT tokens), running declared workloads more efficiently than logged, Goodharting by de-prioritising uncapped optimisation. S1: 1.1× better use of the 20 % cap ≈ 22 % (+ ~0.1 % tiny-conspiracy sandbag). S2: inference = 65 % of allocation; 20 % hidden efficiency → ~13 % of total; plus ~10 % inflated (esp. ZDR) inference |
| 4 | Launder internal inference (employees given external-looking API keys) | 0.2 % | 2 % | S1: self-funded ZDR at $320M/quarter (3.2 % of compute spend, 5× margins → ~0.6 % of internal compute), penalties 3× and 2× → ~0.1 %, ×2 for tighter margins → 0.2 %. S2: 10–20 researchers, 10 % of inference (6.5 % of total) constrained by payouts → 2 % |
| 5a | External AI R&D via collaborating third parties | 5 % | 45 % | partner gets ~5 % of inference at 2× discount and spends 40 % on experiments: (40 % + 5 %) / 9 = 5 % (9 = 3× classifier-margin × 3× external-offering penalty). S2 removes the 9× penalty → 45 % |
| 5b | External data generation via third parties | 2 % | 6 % | data spend tripled in 6 months, 50 % reinvested in tokens → providers reach ~4.5 % of inference (2 % → 6 %), 2× discount → 8 % of inference ≈ 6 % of total; 3× less useful → 2 %. S2 removes the 3× → 6 % |
| 6 | Use normal external inference as training data | 0.2 % | 5 % | penalty ≥ 10×, best guess 20×; ~2/3 of inference is non-ZDR (~40 % of total after the cap) → ~2 %; a small conspiracy smuggles 1/10 → 0.2 %. S2: inject high-value prompts/rollouts at 3× overhead on 10 % of queries (9 % of total) at a 3× penalty → 5 % (rounded on the page) |
| 7 | Exploit the capabilities vs non-capabilities classification | 2 % | 20 % | today 21 % / 75 % / 4 % (inference / R&D / safety); under the cap 65 % / 20 % / 15 %. S1: 5× penalty on unclassified compute, only 10 % of compute on safety with capabilities externalities → 10 % / 5 = 2 %. S2: 3× penalty with a 60 % non-capabilities allocation → 20 % |

**Aggregation** (the page's rows): perfect stacking (sum) 15 % / 114 %; p-norm (p = 2) 7 % / 55 %; top-2
8 % / 65 %; top-1 5 % / 45 %. Preferred: top-2 or p-norm (conspiracy capacity is limited and some attacks are
mutually incompatible, e.g. raising inference share vs raising non-capabilities share). Some attacks are
complementary (secret inference + secret non-inference compute).

## Supplement B — Robust Auditing (anchor `#supplement-b`)

Baseline result restated: S1 ≈ +8 % on top of a 20 % cap (28 % total); S2 essentially unconstrained.

### The 17 measures and the measure × attack matrix

Matrix cells were read from the figure's SVG (`<rect class="curve solid|dashed" data-m=… data-a=…>`;
solid = *addresses directly*, dashed = *partial help*); measures 16 and 17 are drawn as "all attacks".

| # | Measure (short label) | Directly | Partially |
|---|---|---|---|
| 1 | Red-team and improve capabilities classifiers; be conservative; measure capability progress from non-capabilities compute | 7 | 5a |
| 2 | Transparency on non-capabilities research (e.g. publish summaries of 100 compute-weighted projects, narrow redactions) | 7 | — |
| 3 | Data and code provenance; count bought R&D and data toward the cap | 4, 5a, 5b, 6 | 1, 3 |
| 4 | KYC (individual and enterprise customers) | 4 | 5a, 5b |
| 5 | Reduce ZDR surface area (e.g. cap ZDR share of inference) | — | 3, 4, 5a, 5b |
| 6 | Audit major external ZDR users | 5a, 5b | 4 |
| 7 | Broader financial auditing (all accounts, subsidiaries, money flows) | 1 | 4, 5a, 5b |
| 8 | Supply-side cross checks or a serial-number chip registry | 1 | — |
| 9 | Power sensors and auditor-installed analog sensors (multi-layer metering) | 2 | 1, 3 |
| 10 | Auditor-managed logging (auditor software with exclusive control on every host) | 2, 3 | 4 |
| 11 | Auditor-run benchmarks on the live stack (disguised jobs; replay to catch hidden efficiency) | 3 | 2 |
| 12 | Low-level logging (scheduler, DCGM, kernel traces, computation graphs) | 3 | 2 |
| 13 | Random memory spot checks | 3 | 2 |
| 14 | Inference verification (registered weights by hash, reproducible inference, partial recomputation / ZKPs, egress through an auditor-transparent channel) | 3 | 1 |
| 15 | Proof of learning (random replay of training steps; committed checkpoint hashes) | — | 1, 3 |
| 16 | Bug bounties and whistleblower programs | all | — |
| 17 | Researcher cycling, ablation, forced vacations | all | — |

### Robust error tables (after ~6 months of implementation, over the following 6 months)

| Attack | S1 baseline → robust | S2 baseline → robust |
|---|---|---|
| 1 Hidden compute | 1 % → 1 % | 10 % → 1 % |
| 2 Fake idle compute | 3 % → <0.1 % | 8 % → 1 % (layering on spare capacity, ~5 %, within a 20 % power-monitoring error margin) |
| 3 Hidden efficiency | 2 % → 1 % (1.05× instead of 1.1×) | 18 % → 2 % (~10× fewer opportunities) |
| 4 Launder internal inference | 0.2 % → <0.1 % | 2 % → <0.1 % |
| 5a External AI R&D | 5 % → 1 % (audit major users to the same 20 % cap: (20 % + 5 %) / 9 ≈ 3 %, then financial auditing) | 45 % → 2 % ((20 % + 5 %) / 3 ≈ 8 %, then financial auditing) |
| 5b External data generation | 2 % → <0.1 % | 6 % → <0.1 % |
| 6 External inference as training data | 0.2 % → <0.1 % | 5 % → <0.1 % |
| 7 Classification exploit | 2 % → 0.5 % (2× better classifiers × measuring ~50 % of progress = 4×) | 20 % → 5 % |
| **p-norm (p = 2)** | **7 % → 2 %** | **55 % → 6 %** |
| **Top-2** | **8 % → 2 %** | **65 % → 7 %** |

## Supplement C — What are capabilities activities? (anchor `#supplement-c`; by Westover & Sheffield)

**Desiderata:** restricting capabilities compute must substantially slow progress; robust to reframing;
simple enough for experts to adjudicate consistently. **Philosophy:** false positives are better than false
negatives; computationally negligible activities don't matter.

**Default rule:** everything is a *capabilities activity* unless it is one of four exceptions — idle compute,
narrow product development, serving customers, narrow safety activities — and an exception applies only if
the activity does not improve general model capabilities.

* **Idle compute:** the *whole* GPU idle (an underutilised core does not count) for a non-negligible time.
* **Narrow product development:** turning general systems into products, or separate narrow models, if this
  does not make general systems more capable or speed capabilities progress (examples: AI in a document
  editor, AI in glasses, protein folding, recommendation, engagement algorithms, AI-video platforms, ads).
* **Serving customers:** non-capabilities **except** (1) outsourcing capabilities-relevant tasks to customers,
  (2) training on (or iterating against) customer interactions, (3) customers themselves doing AI R&D. For (3)
  a robust classifier must detect it and the company either refuses service or counts the inference as
  capabilities; **for ZDR traffic: refuse based on the classifier, or presumptively count as capabilities.**
  Internal inference is capabilities, except for non-scientist, non-AI-R&D staff (lawyers, marketing, HR,
  communications). Narrow customer fine-tunes (e.g. for a hospital) are non-capabilities.
* **Narrow safety activities (exhaustive):** (1) evaluating model alignment (*would* vs *could*; an alignment
  eval that demonstrates AI R&D capability is a capabilities eval); (2) testing/improving *company-internal*
  security (iterating against pen-test results to improve models is capabilities; external security work is
  delegated to external parties that the company must not strongly direct or use as evaluation signal);
  (3) safety research that is not too dual-use — **whitelist only**: interpretability (post hoc tools,
  interpretability-oriented training/architecture changes without clear capabilities applications), CoT
  informativeness research (no definition given — see README item 1), model persona research (effect on what
  the model *would* do), model organisms that test no new algorithmic ideas, theoretical alignment without
  near-term capabilities applications — **and only with a public project plan at the start and a detailed
  public results report at the end**; (4) monitoring (not part of a loop selecting training-recipe tweaks,
  even at small scale); (5) running misuse/jailbreak classifiers (not as reward models or capability evals);
  (6) searching for and investigating misalignment incidents.
* **Capabilities activities (examples):** central (pre/post-training runs, distillation, capability evals and
  benchmarks, kernels and inference optimisation, AI R&D experiments other than safety/narrow-product,
  scaffolds/prompts/skills improving coding or AI R&D, accelerator design, obtaining/filtering/grading/creating
  AI R&D data incl. RL environments, AI grading used as a training signal); safety work that might improve
  capabilities (debate / scalable oversight / better reward models, conceptual-reasoning work, control and
  monitor evals, dangerous-capability evals, constitutional AI / RLAIF, **training** monitors, **training**
  misuse classifiers, jailbreak-robustness training, improving or patching RL environments); product work that
  might improve capabilities (domain capability training, coding/research scaffolds, robotics, voice/video/
  image models); use of customer inference for AI R&D (the three exceptions above); **unknown or ambiguous
  activities** (presumptively capabilities).

## Supplement D — RSI Deployment Lags (anchor `#supplement-d`)

For the first **N months** after a model is trained (N not fixed; the carve-out example uses six months):

| Design | Rule | Attacks that apply |
|---|---|---|
| Uniform deployment lag | model in cold storage: no internal or external deployment | 1, 2, 3, 8 |
| Internal deployment lag | no internal deployment (external allowed) | 1, 2, 3, 8, 4, 5, 6 (and the lag must cover other companies' models) |
| Internal lag with safety carve-out | no internal deployment except AI safety research | 1, 2, 3, 8, 4, 5, 6, 7 |

**Attack 8 — internal inference from models during training** (e.g. posing real, hard ML problems to the model
in training). Mitigations: training-run size transparency; cap training-run size; an information boundary
around training (code/data found during the run cannot reach ongoing R&D); ban training on AI research; ban or
cap experiment compute inside training runs; a whitelisted operation set (e.g. a computer-use API). With
training runs capped at **10 %** of overall compute and limited experiment compute: residual ≈ **2–4 %**
equivalent error. VCAD is the core verification mechanism because untracked compute could run the lagged
model. Uniform lags look easier to verify than compute reallocation (with less analysis behind that view).
