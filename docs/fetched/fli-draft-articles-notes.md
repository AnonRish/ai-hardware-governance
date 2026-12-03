# FLI — Draft Articles on the Safe Development and Diffusion of AI (provision map)

Source: `FLI` — Future of Life Institute & CIGI, *Draft Articles on the Safe Development and Diffusion of
Artificial Intelligence*, Web v2, 18 Jun 2026 (local: `docs/FLI_Draft-Articles-on-the-Safe-Development-and-
Diffusion-of-Artificial-Intelligence_Web_v2_18Jun2026.pdf`, 82 PDF pages). Page numbers below are the
**printed** page numbers (PDF page = printed − 3 for the Articles/Annexes, e.g. Annex C.1 is printed p. 25 =
PDF p. 22). Paraphrased.

| Provision | Printed p. | Content used | Where in this repository |
|---|---|---|---|
| Art. 3.2–3.4 | 9 | no system may present the Annex A uses/risks/capabilities; providers give guarantees; Agency decides; continuing duty of review | authorization server policy flags |
| Art. 4.1 | 9 | hardware used for advanced AI must have the properties required by the verification/enforcement mechanisms | Extension A (hardware hooks) |
| Art. 5 | 10 | hardware-enabled, privacy-preserving verification per Annex B | Extension B |
| Art. 6.1–6.3 | 10 | Agency investigates and may initiate Annex C; may act before investigating for global catastrophic risk; provider may present evidence and the burden reverts to the Agency, which must lift if it cannot show continued breach | `SUS1` suspension orders (reversible) |
| Art. 7.4 | 11 | certificate of compliance issued and renewed by a licensed third-party evaluator **every six months** | `hwgov.treaty.compliance` (6-month certificate) |
| Art. 7.5 | 11 | providers without a certificate must not be able to develop/deploy advanced AI | lease issuance gate |
| Art. 7.10–7.11 | 11 | States may challenge certificates; the Dispute Settlement Panel decides within a week and may **suspend** a certificate pending resolution | suspension register |
| Art. 8.1 | 12 | measures to deactivate AI systems associated with an emergency | `SUS1` (article = 8) |
| Art. 10.4 | 13 | tax on AI gains of **at least five percent** | tax attestation check (≥ 500 basis points) |
| Art. 10.5 | 13 | providers evading the tax are **not eligible** for a certificate of compliance | lease issuance gate |
| Art. 13.9(k) | 16 | the Agency implements verification and enforcement | — |
| Art. 16.1–16.3 | 19–20 | Dispute Settlement Panel; provisional measures | suspension register (article = 16) |
| Annex A | 21–22 | prohibited uses/risks/capabilities: (1) CBRN; (2) uncontrolled cyber-offensive agents; (3) loss of control — (a) alignment faking, (b) autonomous recursive self-improvement, (c) self-replication, (d) non-interpretability of chain-of-thought, (e) autonomous sabotage; (4) highly effective epistemic manipulation | administrative risk-flag enum only (`AnnexARiskFlag`) |
| Annex B.1 | 23 | interviews; intelligence incl. financial audits, workload classification, energy/thermal/network measurement; **chip registry** (unique ID + declared location); **latency-based location verification**; on-site inspections; whistleblower programs | Modules 3–4, `hwgov.treaty.registry` |
| Annex B.2 | 24 (commentary 70–71) | Agency-owned **neutral verifier data centers** and **prover data centers** with verified, tamper-evident hardware; every verified data center has a **digital perimeter** that stops data entering/leaving unnoticed by both sides; provers make **cryptographic commitments** inside the perimeter; the Agency commits to its verification computations and publishes results without revealing prover data. Commentary: air-gapping, verification of all network traffic with specialised hardware (perimeter and racks/pods), gateways enforcing encryption on all inputs/outputs | `hwgov.perimeter` |
| Annex C.1 | 25 | **domestic** enforcement: authorization to operate given by the State Party, renewed periodically (potentially every few minutes) unless an Art. 3 violation is verified; certificate signed with the State's private key, verified by firmware against the State's public key stored in the firmware binary; **the ID of each signature is stored securely in the chip**; invalid/absent authorization ⇒ the chip refuses new computations until a valid one arrives; on a verified violation no renewal ⇒ **at the start of the next clock cycle** the chips refuse computations; chips in a tamper-proof enclosure with an auxiliary guarantee processor and all memory; **tamper ⇒ the guarantee processor's firmware is wiped and microscopic fuses permanently disable the chip**; States install firmware updates as needed | `cycle_auth_gate` (profile `DOMESTIC_STATE`) |
| Annex C.2 | 26 | identical mechanism with the **Agency** as issuer and key holder; the Agency may require firmware updates | profile `INTERNATIONAL_AGENCY` |
| Annex C commentary (2)–(4) | 73–74 | each authorization is a small file with **the number of allowed clock cycles, which chip it is for, and an authorization identification number** so the chip can check it was not used before; clock cycles chosen as the closest proxy to usage time, easy to count, also useful for tamper detection; period short enough (perhaps minutes) to limit misuse after a violation; the mechanism leaves room for **re-authorization** (corrective action) — unlike permanent disablement; firmware updates may change the "ruleset" for new authorizations | `ACL1` lease fields, anti-replay store, reversible stall vs fuse |
