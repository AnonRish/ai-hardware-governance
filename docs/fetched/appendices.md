# PAI — Appendices (structured extraction)

Source: `PAI` (SHA-256 `8614c8cc…d042`), anchor `#appendices`. Paraphrased; numbers are the page's.

## A1. Aggregating heterogeneous chip data (`#aggregating-heterogenous-chip-data`)

* Need one unit across chip types (some relevant chips are not GPUs, e.g. TPUs).
* Naive weighting by peak FLOP/s is **gameable** (put weaker chips on non-capabilities, stronger chips on
  capabilities). Preferred: the company's own willingness-to-pay methods → an "effective GPU-equivalents"
  metric, with the **conversion ratios published**; ratios far from spot rental prices are evidence of gaming
  (spot prices are only a weak check — thin market, enterprise contracts).
* Worked example (one 240-hour period; the code's golden test reproduces every line exactly):

| Bucket | Chips × hours | Chip-hours | Ratio | H100e-hours |
|---|---|---|---|---|
| Frontier training run (capabilities R&D) | 129k GB200 × 240 h | 31.0M | × 2.5 | 77.4M |
| Experiments (capabilities R&D) | 543k TPU v7 × 240 h | 130.3M | × 2.33 | 303.6M |
| Serving, trained on | 70k Trainium2 × 240 h | 16.8M | × 0.66 | 11.1M |
| Serving customers | 720k Trainium2 × 240 h | 172.8M | × 0.66 | 114.0M |
| Safeguard classifiers | 100k H100 × 240 h | 24.0M | × 1 | 24.0M |
| Non-capabilities R&D | 100k H100 × 240 h | 24.0M | × 1 | 24.0M |
| Idle | 174k H100 × 240 h | 41.8M | × 1 | 41.8M |
| **Total** | | | | **≈ 596M H100e-hours** → capabilities R&D 64 %, trained on 2 %, serving 19 %, safeguards 4 %, non-capabilities R&D 4 %, idle 7 % |

* Alternatives: per-chip-type allocation transparency (no single dial), or a per-chip-type cap (e.g. ≤ 10 % of
  H100-hours *and* ≤ 10 % of B200-hours on R&D).

## A2. Classifying ZDR compute (`#classifying-zdr-compute`)

ZDR (zero data retention) traffic has no stored transcript; perhaps **~30 %** of inference is ZDR (enterprise,
government).

| Pool | Share of total compute | Auditor cannot see | Baseline treatment |
|---|---|---|---|
| External ZDR inference | ~10 % | transcripts | external inference by API key; **KYC**, and AI/data companies may not use ZDR |
| Safeguard monitors on ZDR traffic | ~1.3 % | the monitors' inputs | monitor compute logged and counted like its inputs |
| Internal ZDR inference | < 1 % | transcripts | **all counted as capabilities** |

* External ZDR counts as benign only if: companies doing frontier-relevant AI R&D (incl. data companies) use
  non-ZDR inference (auditable), and ZDR inference has reasonably robust classifiers or aggressive AI R&D
  refusals with a low false-positive rate.
* Safeguards ≈ 4 % of total compute (from a published estimate that ~6 % of R&D compute is safety research
  with a similar amount on safeguards); with ~30 % ZDR, ~1.3 % of total is safeguards on external ZDR.
* Internal ZDR (privileged legal, HR, infohazardous CBRN/cyber material) < 1 %: options — an auditor AI
  samples and classifies inside the ZDR pipeline; classify all internal ZDR as capabilities; or trust
  specific internal keys as non-capabilities.

## A3. How frontier-only AI company pacing could be scoped

* **Include** almost all compute the company rents (IaaS such as Bedrock, Vertex).
* **Exclude** serving of the company's models on compute operated and owned externally (Copilot, Bing, …) and
  Microsoft AI R&D.
* **Large external customers** (threshold suggestion: **> 1 % of the AI company's total compute**) must be
  (i) not doing AI R&D, (ii) VCAD-compliant themselves, or (iii) counted toward the R&D budget.
* Rough Nov 2026 estimates (the page warns: may be off by 50 % or more): OpenAI covered ≈ 3.0M H100e;
  Anthropic covered ≈ 2.4M H100e; Microsoft inference on OpenAI models ≈ 270k (not covered); Microsoft AI R&D
  ≈ 160k (not covered; has OpenAI IP access).
* Microsoft IP loophole options: accept the error; count Microsoft AI R&D toward OpenAI's capabilities budget;
  renegotiate IP sharing; provenance checks on imported research. Best mitigation: bring Microsoft into scope.
* Data providers / non-frontier labs: restrict new IP-sharing agreements; identify AI/data companies via KYC;
  count compute served to data companies toward the R&D cap; data-provenance audits. Scale check: frontier
  data spend ≈ 1/18 of compute spend (BOTEC: ~$10B data-company ARR, 2 $/H100e-hour × 1e4 h/yr × 3e6 H100e
  = $60B/yr compute).
