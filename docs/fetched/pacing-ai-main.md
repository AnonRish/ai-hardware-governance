# PAI — main page and Baseline Methodology (structured extraction)

Source: `PAI` (https://pacing-ai.com/, SHA-256 `8614c8cc…d042`, fetched 2026-11-19T16:18:15Z). Authors as given:
Romeo Dean, Thomas Larsen; page dated 17 Nov 2026 (the AI Futures linkpost is dated 18 Nov 2026). Paraphrased;
anchors are the page's own element ids.

## Proposal (anchor `#home`)

* **VCAD** — Verified Compute Allocation Disclosures: (i) companies regularly report how compute is split
  between capabilities and non-capabilities uses; (ii) a third-party auditor verifies the reports. VCAD is
  then used as the lever for pacing (capping capabilities compute).
* Example disclosure ("today"): serving customers 19 % (of which "trained on" 2 %), safeguard classifiers 4 %,
  capabilities R&D 64 %, non-capabilities R&D 4 %, idle 7 %. Capabilities buckets ("red") = 64 % + 2 % = 66 %;
  non-capabilities ("green") = 34 %.
* Authors' bottom line on robust auditing: plausibly ~5 % extra capabilities compute is achievable as a bound,
  assuming high-taste auditors and broad adoption or high-cost policies, under significant adversarial
  pressure but not large-scale fraud. Supplement B states ~6 % under its Scenario 2.

## Step 1 — workload logging (anchor `#baseline-methodology`, "Step 1")

All compute is logged in GPU-hours, one row per workload, with metadata by workload type:

| Workload type | User | GPU type | Time window | Model | Data | Transcript | Feeds into training? | Other |
|---|---|---|---|---|---|---|---|---|
| R&D | owner | ✓ | ✓ | — | code & datasets | — | — | pointers to child workloads/agents and to the launching agent |
| External inference | API key / OAuth | ✓ | ✓ | ✓ | tokens | iff not ZDR | ✓ | — |
| Internal inference | API key | ✓ | ✓ | ✓ | tokens | iff not ZDR | ✓ | pointer to AI R&D jobs launched |
| Monitoring | owner | ✓ | ✓ | ✓ | tokens | iff input not ZDR | — | pointer to monitored workloads |

## Step 2 — classification and aggregation

* 2.1 aggregate heterogeneous GPU-hours into one unit (e.g. H100-equivalents; see `appendices.md`).
* 2.2 classify capabilities vs non-capabilities with AI classification plus manual review. "Capabilities"
  = any positive capabilities effect, including work with capabilities *and* safety externalities; centrally:
  algorithm/data experiments, data generation or filtering, training more capable AIs, internal inference
  serving those. Full taxonomy: Supplement C.
* 2.3 estimate idle compute: hot spares, downtime, racks not yet in use.
* Category definitions: *serving customers* = external inference (API, web, desktop); *trained on* = the
  subset of external inference that feeds back into capabilities (trained on directly, paraphrased, …);
  *safeguard classifiers* = misuse monitors; *internal inference* = evaluations, internal coding agents, RL
  rollouts, subdivided into capabilities and safety; *non-capabilities R&D* = minimal capabilities
  externalities; *capabilities R&D* = all other R&D.

## Step 3 — disclosure

* Example cadence: every **two weeks**, covering that period.
* Contents: (1) overall allocation estimate; (2) methodology used to make and audit it; (3) possible
  mistakes, discrepancies the auditor could not resolve, and an error-rate estimate; (4) chip-conversion
  ratios; (5) descriptions of **N (e.g. 30)** non-capabilities projects sampled randomly **in proportion to
  compute**.
* Channel: start in the company's **SB 53** frontier AI framework; move to a channel with real liability
  (financial disclosures, or regulation with teeth).
* Residual risks even with good channels: executive deception; Goodharting without explicit lies (notably
  attacks 5 and 7) — so reports should explicitly claim the company is *not* doing those; conspiracies
  unknown to leadership.

## Step 4 — third-party verification (sub-steps numbered 3.1–3.4 on the page)

* 3.1 **Completeness** — financial data and compute contracts vs reported GPU-hours; datacenter capacity
  information.
* 3.2 **Integrity** — spot-check a random set of workloads (metadata vs GPU-hours estimated from the auditor's
  understanding of the stack; optionally compiler/live-stack visibility); review the logging code for bugs
  and backdoors.
* 3.3 **Classification accuracy** — independent classification pipeline; manual review of a fraction of the
  company's classifications; public summaries of non-capabilities projects.
* 3.4 **Goodharting signs** — major contracts subsidising inference for other large companies; one
  non-capabilities project absorbing outsized compute.
* Auditors may also run private researcher interviews (ask about anything suspicious; check that workloads the
  researcher launched were logged correctly).
