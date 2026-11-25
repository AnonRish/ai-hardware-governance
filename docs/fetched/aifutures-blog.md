# AIF — "Pacing AI via Compute Reallocation" linkpost (structured extraction)

Source: `AIF` (https://blog.aifutures.org/p/pacing-ai-via-compute-reallocation, SHA-256 `a0d9d0b5…3b72`,
fetched 2026-11-19T16:18:16Z). Authors as given: Thomas Larsen, Romeo Dean; 18 Nov 2026. Paraphrased.

## Headline

* Pacing via compute reallocation from **January 2027** with a **15 %** capabilities cap is estimated to delay
  the intelligence explosion by roughly **one year**; the authors say this alone is probably insufficient and
  should be followed by a more durable regime.
* Two components: transparency (VCAD) and reallocation of compute away from capabilities R&D.

## Slowdown arithmetic (footnotes 3–4 and the "how much slowdown" section)

* Example: 20 % cap + 6 % exploited error = **26 %**, vs ~**75 %** of compute on capabilities R&D at a leading
  company today ⇒ an immediate **~3×** cut in capabilities R&D compute.
* Best guess for the resulting slowdown of progress: **~1.5–2×** in the short term.
* **Cobb-Douglas** model `C^α · L^(1−α)`: compute share **α = 0.4–0.6** ⇒ a 3× cut gives `3^α ≈ 1.55×–1.9×`;
  α = 0.5 ⇒ **1.73×**; limiting cases 1× (α = 0, compute irrelevant) and 3× (α = 1, compute the only
  bottleneck).
* **Phantom company**: a copy of the company with 3× less compute growing at the same rate trails the leader by
  a fixed calendar delay at the same pace; a one-time 3× cut moves the frontier company onto the phantom's
  trajectory, so later milestones are delayed more (approaching the fixed lag) while the slowdown *rate*
  shrinks toward zero.

## Model runs (reference data only — the AI Futures Model is not reimplemented here)

* Modified AI Futures Model (Nov 2026 code, D. Kokotajlo's Aug 2026 median parameters with listed changes):
  without pacing SAR Aug 2027, TED-AI Oct 2027; a 3× cut from Jan 2027 delays SAR ≈ **4 months** and TED-AI ≈
  **5 months**; milestones crossed ≈ **24 %** slower.
* Footnote 6 describes a second run (E. Lifland's Aug 2026 median parameters; serial coding uplift 12× in
  Oct 2026, excess-uplift doubling time 3.5 months), calibrated so SAR without pacing matches the first run.
  Its delay figures are **not** in the retrieved text (they may be in a chart image, which was not inspected)
  — `[REQUIRES_SOURCE_INSPECTION]`. An automated summariser proposed "+6 / +9 months" for this run; that
  claim could not be found in the page text and is deliberately not used anywhere in this repository.
* Other figures: algorithmic progress 3×–30× per year (range of estimates); compute ~5× per year.

## Verification tiers (implementation pathways)

| Tier | Mechanism | Notes as given |
|---|---|---|
| 1 | No external verification — SB 53 Frontier Safety Framework | small civil penalties (fine up to $1M) |
| 2 | Ongoing financial disclosures | investor lawsuits; executive criminal liability (15 U.S.C. §78j, 18 U.S.C. §1350 cited) |
| 3 | Third-party embedded baseline audit | employee-level access, log inspection, job submission, classifier red-teaming |
| 4 | Third-party robust audit | all robust-auditing measures |
| 5 | Hardware verification (long term) | hardware security plus software measures such as ZKPs |

Target: disclosures trusted within ~5 % of total compute. The post's total-error-by-scenario table is an
image that was not inspected; the authoritative numbers used here are PAI Supplement B's p-norm rows —
baseline S1 7 %, S2 55 %; robust S1 2 %, S2 6 % — which match the post's prose ("~6 % even assuming a
leadership-backed conspiracy").

## Other design axes recorded

* **Cap design:** now an *unconditional* capabilities cap adjusted over time; long term *conditional*
  triggers tied to safety/security requirements.
* **Coverage:** US top 2 (~3-month lead), US top 5 (~6-month lead), all domestic, then international.
* **Disclosure granularity:** baseline (initial diagram + safety transparency sample) → granular (RL rollouts /
  synthetic data, agent swarms, evals, employee use) → total research transparency.
* **Other pacing levers:** R&D compute reallocation, researcher holidays (e.g. 1–2 working days/week),
  capabilities limits on training, internal deployment lag.
* **Algorithmic overhang:** caps on capabilities that do not also limit algorithmic progress let an overhang
  accumulate; when lifted (or leaked to trailing actors) capabilities jump back toward the original trend.
  The authors recommend pairing direct capability restrictions with limits on algorithmic progress.
