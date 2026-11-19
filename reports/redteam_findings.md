# Gate 3 — red-team findings log

Scope: re-read of the security-relevant sources after the Module 3/4 build — firmware state machine and every
verification path (quorum, heartbeat, licence, batch ticket, window ticket), AWIC chip boundary and weight-
lock FSM, router / sealing / recomputation / beacon, training-transcript verifier, fab reconciliation,
location attestation, CPU-TEE classifier model, gate runner — plus a pattern sweep of `src/` for unsafe
deserialisation, shell use, non-constant-time MAC comparison and non-cryptographic randomness in security
code (no hits besides one correct `hmac.compare_digest`), and a comparison of `ARCHITECTURE.md` with the code.
Severity is relative to the stated threat model (a treaty party operating the hardware) and to what each
component claims.

Status: `FIXED` = fix applied and the named regression test was observed to pass (2026-11-18, before the
Gate 1/2 re-run recorded in `VERIFICATION_REPORT.md` §5) · `DOCUMENTED` = residual risk recorded in
`THREAT_MODEL_AND_ASSUMPTIONS.md` §5, no code change.

Files re-read with no finding: `firmware/flexheg/src/{quorum,heartbeat,license,ticket}.rs`,
`rtl/awic/awic_top.sv`, `rtl/awic/awic_weight_auth.sv`, `src/hwgov/beacon.py`, `src/hwgov/router/sealing.py`
(apart from RT-08), `src/hwgov/location.py`.

| ID | Severity | Component | Finding | Fix / evidence | Status |
|---|---|---|---|---|---|
| RT-01 | Medium | `firmware/flexheg/src/state.rs` `authorize_window` | WIN1 tickets carry a `pod_id` that the firmware never compared with the device's pod: a window authorised for one pod was accepted by a device in another | `DeviceConfig.pod_id`; ticket for another pod → `WrongDevice` before the sequence is consumed; simulator `CONFIG pod=` · `tests/m2_flexheg/test_firmware.py::test_bandwidth_window_ticket_quorum_and_replay` | FIXED |
| RT-02 | Medium | `src/hwgov/router/gateway.py` | The router bounded `output_len` but not the response ciphertext length, nor the recipient sets: a cluster could append data (e.g. weight fragments) to a response or wrap its key for an extra recipient — exfiltration through the only egress path | `payload_conforms()`: ciphertext = declared length + tag, recipients exactly {provider, enclave} (responses) / {cluster, enclave} (requests), fixed-size nonces and wraps · `tests/m3_boundary/test_router_recompute.py::test_router_blocks_exfiltration_through_responses` (padding and extra-recipient clusters) | FIXED |
| RT-03 | Medium | `src/hwgov/router/gateway.py` routing | Round-robin routing ignored which cluster a request was sealed to (undecryptable routing with > 1 cluster; recipient set unchecked) | route to the single non-enclave recipient, which must be an attached cluster serving the model · `test_router_routes_to_the_sealed_cluster_and_rejects_replays` | FIXED |
| RT-04 | Low | `src/hwgov/router/gateway.py` | Duplicate `request_id`s were served again | request ids single-use after a successful serve · same test | FIXED |
| RT-05 | High (protocol model) | `src/hwgov/training_proofs.py` | The verifier checked checkpoint signatures against the key shipped inside the prover's own transcript | `registered_devices` (FlexHEG registry) required · `tests/m4_location_fab_ledger/test_training_proofs.py::test_checkpoints_signed_by_an_unregistered_key_are_rejected` | FIXED |
| RT-06 | Low | `src/hwgov/fab.py` | Records of another fab/line counted towards a line | `fab_id`/`line_id` required in `reconcile_line`; foreign records excluded and reported · `test_fab.py::test_records_from_another_line_are_rejected` | FIXED |
| RT-07 | Low | `src/hwgov/recompute.py` | Verdicts were not bound to an audit epoch (replayable across epochs) | `SignedVerdict.epoch` in the signed body · `test_audit_epochs_are_bound_to_the_tap_and_verdicts_to_the_epoch` | FIXED |
| RT-08 | Info | `src/hwgov/router/sealing.py` | Residual subliminal channel: the serving cluster chooses the content key, nonces and ephemeral key of each response (~100 bytes per response indistinguishable from randomness) | after RT-02 the covert rate is bounded by request rate × ~100 B; recorded as residual risk | DOCUMENTED |
| RT-09 | Info | `src/hwgov/recompute.py`, `src/hwgov/router/bottleneck.py` | Non-gameable sampling relied on the tap head being published before the beacon commit phase, without enforcement | audit rounds must use `epoch_round_id(tap.head)` as round id, so every commitment provably postdates the traffic; `audit_epoch` rejects unbound rounds · same test as RT-07. The bottleneck service's report sampling keeps the documented ordering assumption | FIXED (router tap) / DOCUMENTED (bottleneck) |
| RT-10 | Info | `firmware/flexheg/src/state.rs` `consume_flops` | Lifecycle checked without `refresh()`: consumption reported between licence expiry and the next `tick` is still metered; the accelerator interlock itself is evaluated live | no change: metering after the fact does not open the interlock | DOCUMENTED |
| RT-11 | Info | `src/hwgov/training_proofs.py` `certified_order` | 64-bit modulo reduction bias ≤ n / 2^64 per draw | negligible at any realistic dataset size | DOCUMENTED |
| RT-12 | Info | `ARCHITECTURE.md` §6.3 | Described the pod limiter as a policer with a dropped-bytes alarm; the RTL is a shaper whose alarm counts stalled port-cycles | text corrected (shaper semantics, fail-closed config, observer property, policer-only gateway) | FIXED |
| RT-13 | Low | `src/hwgov/awic/classifier_tee.py` | Non-injective policy encoding: version `"v\|8"` + `max_tokens=1` encoded exactly like version `"v"` + `max_tokens=8` + denied 1-gram `(1,)` (demonstrated), so two different policies shared one TEE measurement | canonical sorted-key JSON · `tests/m1_awic/test_classifier_and_capacity.py::test_policy_encoding_is_injective` | FIXED |
| RT-14 | Info | `ARCHITECTURE.md` §7 | Location text (fibre speed, "site inside every bound") and ledger text (Monte-Carlo uncertainty) did not match the implementation | text corrected (vacuum c, triangle-inequality acceptance, interval uncertainty) | FIXED |
| RT-15 | Medium | `src/hwgov/fab.py` | ARCHITECTURE promised a hash-chained wafer log, but records were only individually signed: truncating the most recent records was undetectable by sequence checks | `WaferRecord.prev` hash chain, `sign_chain`, chain verified from the previous inspection's head to the tool head read on site · `test_fab.py::test_hash_chain_catches_truncation_that_sequence_checks_miss` | FIXED |
| RT-16 | Low | `src/hwgov/training_proofs.py` | Checkpoints were not checked for completeness or bound to their position; the docstring claimed a hash chain | exact checkpoint steps required; SNP1 nonce = H(run, step); report counter strictly increasing; docstring corrected · `test_checkpoint_sequence_must_be_complete_and_position_bound` | FIXED |
| RT-17 | Low | `src/hwgov/training_proofs.py` | The run specification was taken from the prover's transcript, not from registration | `registered_spec` required; all derived checks use it · `test_transcript_cannot_change_the_registered_specification` | FIXED |

Totals: 17 findings — 1 high (protocol model), 4 medium, 6 low, 6 informational; 13 fixed (2 of them
documentation), 1 partly fixed / partly documented, 3 documented. No high- or medium-severity item is open.
