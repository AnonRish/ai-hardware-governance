# Gate 3 red-team audit — Extensions A–D (2026-11-19/20)

Independent, fresh-context, read-only audit by a subagent (no builds, simulations or proofs of its own;
pure-Python demonstrations only). Scope: every Extension A–D artifact (RTL, formal, firmware, Python, specs,
tests, `scripts/verify_all.sh`, ARCHITECTURE §9–§15, TASKS) against the seven sources. The auditor's report is
summarised below with the fix applied for each finding; `VERIFICATION_REPORT.md` §8 records the re-run of the
gates after the fixes.

| # | Severity | Finding (auditor's evidence, abridged) | Resolution |
|---|---|---|---|
| 1 | critical | `acg1_receiver`: a stale `done_seen_q` (set by the HMAC completion of an over-long or aborted previous message landing in the new message's `R_START` cycle) made the receiver compare the tag against the all-zero `mac_tag` of a busy engine, so a forged ACG1 with a zero tag passed the MAC check. Not covered by any proof (the lease-core proof abstracts the receiver) or test. | see "Fix status" |
| 2 | critical | Anti-replay store, suspension state and ruleset floor were volatile in firmware and gate; ACL1 had no validity; the replay floor was loaded only by the test driver; property (c) only held per reset epoch. A power cycle re-enabled every previously issued lease. | see "Fix status" |
| 3 | high | Lease stockpiling defeated non-renewal and suspension: any unused older lease lifted a suspension; no per-chip issuance limit. | see "Fix status" |
| 4 | high | The authorization server checked a registered *serial* but signed the requester-supplied `chip_id`. | see "Fix status" |
| 5 | high | The VCAD pooled cap counted authorized-but-unused and overlapping cycles; alternating inference-only and capabilities leases on one chip pumped the pool (12 full capabilities leases at a reported 19 %). | see "Fix status" |
| 6 | high | Tier-5 validation accepted a disclosure that omitted a registered chip (demonstrated: `valid`, tier 5, capabilities share 0 with a full-period capabilities chip dropped); first-period receipts were unanchored; conversion ratios came from the prover. | see "Fix status" |
| 7 | high | Beacon-seeded sampling was grindable through the free-text company name in the seed, and the population was chosen after the beacon (demonstrated: a 10 % project escaped all 30 draws after 2 variants). | see "Fix status" |
| 8 | medium | Tamper latch and fuse-burn request lived in the functional reset domain (tamper during reset ignored; a reset right after a one-cycle tamper cleared the burn request); property (b) did not state tamper ⇒ fused; the Python twin disagreed with the formal environment. | see "Fix status" |
| 9 | medium | `op_limits_gate` Mandatory Power-Off was volatile across reset and `power_enable` was high while unconfigured; resume orders were not bound to a facility or checked for age. | see "Fix status" |
| 10 | medium | Whitelist verifier not fail-closed: `torch.load`, `torch.hub.load`, `torch.utils.cpp_extension.load_inline`, dunder chains and `numpy.load(allow_pickle=True)` passed. | see "Fix status" |
| 11 | medium | CCC "networked" test applied per host pair, not to aggregate inter-host bandwidth (a 10-host star of 24 Gbit/s links produced no CCC). | see "Fix status" |
| 12 | low | `AdmissionController` compared rounded display strings, so an undeclared CCC could grow. | see "Fix status" |
| 13 | low | `zk.verify_workload_opening` accepted out-of-range (including negative) openings. | see "Fix status" |
| 14 | low | The audit error-bound scenario (S1/S2) was chosen by the prover. | see "Fix status" |
| 15 | low | Documentation inaccuracies (RCP1 golden replay in RTL claimed; offsets package name; `0 < cap_quota`; a cycle-accounting comment; TASKS item range; receipt chip ID not bound to the countersigning key). | see "Fix status" |
| 16 | low | Hard-coded empirical thresholds (70 W idle draw, detector tolerances, 700 W in `PowerRecord`) without provenance. | see "Fix status" |
| 17 | low | Stray 0-byte files `src/{flops,lib,receipt,state}.rs`. | see "Fix status" |
| 18 | info | Documented assumptions (gate key provisioning, quorum distinctness by index, raw-int `Lease.validate`, CXXRTL derived-clock reasoning — judged correct). | see "Fix status" |

The auditor also listed what it checked and found correct: byte layouts and constants across Python / Rust /
RTL, replay-window semantics, constant-time comparisons, Ed25519 `verify_strict`, lease-core cycle counting
and priorities, the (a)–(e) assertions (no vacuous assumptions; meaningful covers), the meter partition proof,
`op_limits_gate` bucket arithmetic, the clock gate (no glitch path), exact u128 / integer arithmetic and the
source figures, the ZK construction (subgroup checks, transcript binding, no-wrap bound), the perimeter
cryptography, the gate mapping and `verify_all.sh` exit propagation, and the safety scope.

## Fix status

Every finding is fixed. Regression tests were added for each, and they are mapped in the adversarial checklist
(`src/hwgov/gates.py`, items 10–24).

Only finding 1, and the receiver bug found while fixing it, was reproduced against the unfixed code in this
session: the four new receiver tests failed on the old RTL, a demonstration script showed the forgery
accepted, and BMC found a counterexample. For every other finding the auditor's evidence (code analysis and
pure-Python demonstrations) stands, and the new tests ran against the fixed code only. Finding 2's tests
could not run against the old firmware at all, because its simulator had no power-cycle command; the finding
follows directly from the old code, where all of that state lived in RAM.

1. **Receiver forgery (critical) — fixed.**
   - Demonstrated before the fix, in CXXRTL on `cycle_auth_gate`, for three ways of abandoning a MAC: an
     over-long message, a suspension in the tag phase, and a suspension while waiting for the MAC. In each
     case the abandoned HMAC completed 311–313 cycles later. A zero-tag forged ACG1, started so that its
     `R_START` coincided with that stale completion, was **accepted and authorized 1,000 compute cycles**
     (and lifted the suspension).
   - Fix in `rtl/flexheg/acg1_receiver.sv`: `mac_start` clears the completion flag with priority over
     setting it, and the tag compare also requires a non-zero engine tag.
   - Found while fixing: an abort in the cycle carrying the last tag byte left the receiver draining the
     *next* message. The receiver now takes no byte in an abort cycle.
   - New formal job `formal/acg1_receiver.sby`. The HMAC is a free stub constrained only by its interface
     contract, stated against an engine-phase monitor; abandoned computations may complete at any later
     cycle. Property: rx_tag_ok implies the tag equals this message's own completed MAC, over exactly bytes
     [0, ACG1_MAC_LEN) when format_ok.
     - Against the unfixed receiver, BMC finds a counterexample at step 10: a 1-byte message aborted in
       `R_WAIT`, then a new start in the cycle of the stale `done`.
     - The fixed receiver is proved by k-induction. Covers show the attack timing and a reported (not hung)
       message after a stale completion. A full-length acceptance witness would need a ≥ 150-step trace: a
       depth-172 BMC cover timed out after 3,600 s, so that witness is the co-simulation below.
   - Regression tests (`test_rtl_cycle_auth.py`):
     - `test_abandoned_mac_completion_never_validates_the_next_message`: three abandonment modes, five
       alignments each. The alignment hit is asserted, and a genuine lease at the exact alignment is still
       accepted.
     - `test_abort_on_the_last_tag_byte_does_not_swallow_the_next_message`.
2. **Volatile replay state (critical) — fixed in four layers.**
   - **Firmware:** new `nvstore.rs`. A rollback-protected `LeaseStore` with an integrity-checked `LSN1`
     record holds:
     - the anti-replay window, the last order ID, the ruleset floor, the revocation floor and the
       suspension flag;
     - the record is restored by `SecureProcessor::boot` (a corrupt record refuses to boot);
     - a lease is committed *before* its ACG1 is released (write-ahead), and the store refuses any
       weakening commit;
     - the simulator models power cycles (`REBOOT`: fuses and store survive, RAM and keys are lost) and
       store faults (`NVFAULT`).
   - **Protocol (schema version 2):** `ACL1` gains `not_after` (112 B; ACG1 148 B, MAC over [0, 116)),
     enforced by the firmware's secure clock at install time and while running. Golden vectors were
     regenerated and the layouts checked across Python, Rust and the RTL package.
   - **Gate:** `cycle_lease_core` refuses to leave KEYLOAD until the persisted floors (replay high-water
     mark *and* ruleset floor) have been written. `GATEKEY` returns them, and the drivers load them after
     every reset.
   - **Formal:** `auth_replay_window` proves non-replay *across any number of resets* given the restore
     contract (each epoch starts with a floor ≥ the highest ID ever accepted).
   - Tests:
     - `test_power_cycle_never_revives_a_consumed_lease_or_an_old_ruleset`,
       `test_lease_validity_end_on_the_secure_clock`,
       `test_store_failure_releases_no_gate_message_and_suspensions_fail_safe` (firmware);
     - `test_gate_refuses_to_lock_until_the_persisted_floors_are_restored` (RTL);
     - `test_power_cycling_processor_and_gate_keeps_every_used_lease_dead` (end-to-end, through the Rust
       firmware and the RTL).
3. **Stockpiling (high) — fixed.**
   - `SUS1` gains `min_authorization_id` (93 B). The authority sets it to its next unissued ID, and the
     firmware persists it, refusing earlier leases with `Revoked`, also after power cycles.
   - The authorization server issues at most one lease per chip per renewal interval, each expiring
     `lease_validity_seconds` after issue (a new parameter, marked as a choice).
   - Tests: `test_suspension_voids_stockpiled_leases_also_across_power_cycles`,
     `test_leases_cannot_be_stockpiled_or_outlive_a_suspension`.
4. **Requester-chosen chip ID (high) — fixed.**
   - `ChipEntry` carries the FlexHEG `device_id`; duplicates are refused at registration.
   - `LeaseRequest` no longer has a `chip_id`, so the lease always names the registered device.
   - Test: `test_lease_names_the_registered_device_id_never_a_requested_one`.
5. **Pool pumping (high) — fixed by the per-chip rate.**
   - A chip's authorized cycles can no longer exceed its wall-clock capacity, so issuing unused inference
     leases cannot inflate the pool's denominator.
   - Capabilities cycles therefore stay at most `cap` × fleet compute time, idle included, as PAI
     Supplement C defines the total.
   - Test: `test_capabilities_pool_is_bounded_by_wall_clock_capacity` (four refused bursts per interval,
     8 of 40 intervals capabilities).
6. **Tier-5 omissions (high) — fixed.**
   - Every anchored chip must report, unless the verifier excludes it.
   - Opening anchors are mandatory (the commissioning receipt in the first period).
   - Conversion ratios come from `TrustAnchors.conversion_ratios`, and disclosed ratios must equal them.
   - Test: `test_tier5_requires_every_registered_chip_and_verifier_anchored_ratios` reproduces the
     auditor's case (capabilities chip and its work left out), which is now refused.
7. **Grindable sample (high) — fixed.**
   - The seed is now SHA-256(beacon, *anchored* company identity, period, population commitment), where the
     population commitment is published before the beacon and anchored by the verifier.
   - Test: `test_sample_cannot_be_ground_through_the_name_or_a_late_population`.
8. **Tamper latch in the functional domain (medium) — fixed.**
   - `tamper_q` (which is also the burn request) moved to an always-on, battery-backed domain
     (`aon_rst_n`). It latches a tamper in any cycle and survives functional resets; the FSM fuses from any
     state while it is set.
   - The formal property (b) is now "tamper ⇒ fused from the next cycle on, across resets". The Python
     twin matches the formal environment.
   - Test: `test_tamper_latch_is_not_withdrawn_by_a_functional_reset` (both timings).
9. **Volatile power-off (medium) — fixed.**
   - `op_limits_gate` holds the Mandatory Power-Off order in an always-on latch, so a reset returns the gate
     to PO_OFF until an authenticated resume.
   - `power_enable` is high only when the gate is configured and running.
   - `resume_authorized` checks the facility and the order's age (`resume_order_max_age_seconds`).
   - Proofs updated (latch/state agreement, order survives resets, power only when configured).
   - Tests: `test_power_off_survives_functional_resets_and_power_needs_a_configuration`; the lockstep test
     now injects functional resets.
10. **Whitelist (medium) — fixed (heuristic, fail-closed).**
    - Every name reached through an import must match `allowed_names`, and a wider deny list overrides it.
    - Dunder access (except `__init__`), a module object used as a value, assignment or `setattr` into
      imported modules, and reflective calls with computed names all fail.
    - All of the auditor's bypasses are test cases.
11. **CCC aggregate (medium) — fixed.** Bandwidth is aggregated per connected set of linked hosts. Star and
    chain test.
12. **Admission strings (low) — fixed.** Groups are compared by their exact chip-serial sets. Test with a
    sub-rounding growth.
13. **ZK openings (low) — fixed.** Value must be in [0, 2^nbits) and blinding in [0, L). Test with values
    and blindings shifted by ±L.
14. **Prover-chosen scenario (low) — fixed.** `TrustAnchors.audit_scenario` (default S2) fixes the scenario
    used for the bound; an audit naming another scenario is refused.
15. **Documentation (low) — fixed.**
    - golden.py, the RTL test docstring and ARCHITECTURE no longer claim RCP1 golden replay in RTL.
    - Offsets now point to `acg1_pkg`/`rcp1_pkg`, and the diagram says `0 < allowed_cycles`.
    - The cycle-accounting comment now states the two uncharged cycles, and TASKS lists items 10–24.
    - `verify_receipt_signature` now requires the receipt's chip ID to be the countersigning key's
      device ID.
16. **Thresholds (low) — fixed.** `h100_idle_power_watts`, `capacity_completeness_tolerance` and
    `benchmark_replay_tolerance` are new parameters marked as choices; `PowerRecord` and the checks default
    to the parameters.
17. **Stray files (low) — fixed.** The four empty, untracked `src/*.rs` files were deleted.
18. **Assumptions (info) — addressed.**
    - Duplicate authority keys are refused (Python `LeaseAuthority` and Rust `AuthoritySet`).
    - `Lease.validate` range-checks the profile and lag codes.
    - Gate-key provisioning and the CXXRTL derived-clock reasoning (relies on CXXRTL evaluation order;
      cannot reveal clock-gating timing hazards) are recorded in `THREAT_MODEL_AND_ASSUMPTIONS.md` and
      `VERIFICATION_REPORT.md`.

Re-verification after the final edit: see `VERIFICATION_REPORT.md` §8 (`scripts/verify_all.sh`, from scratch).
