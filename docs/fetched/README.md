# Fetched live sources — provenance manifest

Phase 0 of the Extension A–D work fetched the live Pacing AI / VCAD proposal and the MIRI 2026 agreement
(which is **not** present in `docs/` — see "Local PDFs" below). This directory records *where* every
number used by the specs and tests came from.

**What is (and is not) stored here.** The fetched pages are copyrighted. The raw bytes were analysed
outside the repository and are identified below by SHA-256; the files in this directory are *structured
paraphrases* of facts (numbers, thresholds, category labels, rule structure) with section anchors, not
copies of the authors' prose. Where the specs in `specs/` encode a value, the JSON entry carries a
`source` pointer back to the anchor listed in these files.

## Retrieval log

| Key | URL | Fetched (UTC) | HTTP | Bytes | SHA-256 of response body | Server metadata | Method |
|---|---|---|---|---|---|---|---|
| `PAI` | https://pacing-ai.com/ | 2026-11-19T16:18:15Z | 200 | 1,482,612 | `8614c8ccdd0ae213d4718e2b025d15dca1f831daab269c686b015388c731d042` | Last-Modified `Thu, 19 Nov 2026 13:56:43 GMT`; ETag `W/"d2aee8881af405eb221213cfe89e3063"` | `httpx` GET (Python 3.12, generic UA), HTML text extraction with BeautifulSoup; cross-read with WebFetch (2 windows, offsets 0 and 100000) |
| `AIF` | https://blog.aifutures.org/p/pacing-ai-via-compute-reallocation | 2026-11-19T16:18:16Z | 200 | 395,753 | `a0d9d0b55fd62e7482f8decbdbe5c85d1289baa67232df02dd84deb795603b72` | ETag `W/"609e9-fuJle0wlBkr5y+IhqFJkdwcCP+Q"` | `httpx` GET + WebFetch |
| `MIRI26` | https://arxiv.org/html/2511.10783v3 | 2026-11-19T16:20:50Z | 200 | 572,952 | `6623188c7bb404ea69275e03b4f020aeacadeec9bea38582a7abddc41f6f5794` | Last-Modified `Mon, 24 Aug 2026 18:58:55 GMT` | `httpx` GET of arXiv's HTML rendering of v3 + WebFetch (3 windows) |
| `MIRI26-abs` | https://arxiv.org/abs/2511.10783 | 2026-11-19T16:20:50Z | 200 | 42,053 | `c05680afc907c1806afda6b402460e368ea5b97f06d7f58359ea749362ea5246` | — | `httpx` GET (version history: v1 2025-11-13, v2 2025-11-17, v3 2026-05-08) |

The PAI page is server-rendered: all four supplements and the three appendices are present in the static
HTML (130,521 characters of extracted text), so no headless browser was needed. Playwright is not
installed on this host and was not used.

## Files

| File | Content |
|---|---|
| `pacing-ai-main.md` | `PAI` front matter + Baseline Methodology (Steps 1–4), disclosure categories and example allocation |
| `supplements-a-to-d.md` | `PAI` Supplement A (attack taxonomy, scenarios, per-attack and aggregate errors), Supplement B (17 measures, measure × attack matrix extracted from the figure's SVG data attributes, robust error tables), Supplement C (capabilities taxonomy, narrow-safety whitelist, transparency gate), Supplement D (deployment-lag designs, Attack 8) |
| `appendices.md` | `PAI` appendices: heterogeneous chip aggregation (worked example to the H100e-hour), ZDR compute pools and rules, frontier-only scoping |
| `aifutures-blog.md` | `AIF`: headline estimate, slowdown arithmetic (Cobb-Douglas, phantom company), model runs, verification tiers, adoption/coverage options |
| `miri-asi-agreement-2026.md` | `MIRI26`: Article II definitions 4–20, Articles IV, V, VII, VIII, X, XI, XV (+ Notes on XV), Appendix D |
| `fli-draft-articles-notes.md` | `FLI` (local PDF): page map and the exact provisions used (Art. 3–8, 10, 13, 16; Annexes A, B.1, B.2, C.1, C.2 and their commentary) |

## Local PDFs (`docs/`) vs the task statement

| Task statement path | Actually present | Used as |
|---|---|---|
| `docs/The-Feasibility-of-a-Hardwired-Pause.pdf` | `docs/hardwired-pause.pdf` | `HP` (unchanged, Modules 1–4) |
| `docs/AI-2027.pdf` | `docs/ai-2027.pdf` | `A27` |
| `docs/AI-2040-Plan-A.pdf` | `docs/AI-2040.pdf` | `A40` |
| `docs/MIRI-Verification-Mechanisms-2024.pdf` | `docs/Mechanisms-to-Verify-International-Agreements-About-AI-Development-27-Nov-24.pdf` | `MIRI` |
| `docs/FLI-Draft-Articles-AI-Treaty.pdf` | `docs/FLI_Draft-Articles-on-the-Safe-Development-and-Diffusion-of-Artificial-Intelligence_Web_v2_18Jun2026.pdf` (82 pp., v2, 18 Jun 2026) | `FLI` |
| `docs/MIRI-ASI-Agreement-2026.pdf` | **absent** — `docs/bill.pdf` is a different document (a ControlAI US "ASI bill" discussion draft, 24 pp.) | `MIRI26` read from arXiv HTML v3 (above); `bill.pdf` is not one of the seven sources and is not used |

## `[REQUIRES_SOURCE_INSPECTION]` — items that could not be resolved from the retrieved text

1. **PAI Supplement C, "CoT informativeness research"** is listed in the narrow-safety whitelist with no
   definition. The classifier (`hwgov.vcad.classifier`) accepts the label only under the same public
   pre-registration + final-report gate as the other whitelisted areas; the boundary of the area itself is
   unresolved.
2. **PAI client-side widgets.** The allocation dial (`<input type="range">`) and the attack-map views
   (`window.VCAD_ATTACK_VIEWS`, a JavaScript object literal, not JSON) were not executed. The embedded
   `window.VCAD_DOC` JSON (18,340 characters) was parsed: it contains only prose that is also in the
   rendered HTML (summaries, rationales, measure details 1–12, the logging table). No normative formula was
   found in the inspected payloads; any computation inside the JS views is unverified.
3. **MIRI26 page numbers.** The arXiv HTML rendering has no page numbers, so page references in the task
   statement (e.g. "Art. XV p. 47") are not verified; this repository cites Article/paragraph instead. The
   multi-party "mutual killswitch" and "hardware licensing lock" appear in the *Notes on Article XV*, not in
   the Article text.
4. **Supplement C authorship.** The page credits Supplement C to Alek Westover and Nathan Sheffield; it
   states no organisational affiliation, so none is asserted here.
5. **Annex C "modes", workload masks and capabilities quotas** are not in FLI or PAI. They are this
   repository's design layered on Annex C's cycle-counted authorizations (ARCHITECTURE.md §9.2).
6. **AI Futures Model trajectories** (SAR / TED-AI dates under pacing) are recorded as reference data
   points; the AI Futures Model itself is not reimplemented, and the simulator in `hwgov.vcad.pacing` does
   not claim to reproduce those runs.
