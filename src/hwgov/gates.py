"""Gate runner for the triple-check protocol (ARCHITECTURE.md §8); entry point ``tools/verify.py``.

Gate 1 — build / lint / synthesis / CAD cleanliness (0 errors, 0 warnings): slang -Weverything on every RTL
top, Yosys generic + Xilinx 7-series synthesis, ruff check, ruff format --check, mypy --strict, cargo build
(std + no_std) / clippy -D warnings / fmt --check, MSVC /W4 /WX for the gateway C core, OpenSCAD
--hardwarnings renders + STL validation, kicad-cli ERC + netlist match.

Gate 2 — simulation, formal and adversarial negatives: pytest (all suites, JUnit XML), cargo test, the native
C self-test, every SymbiYosys task, and the adversarial checklist (items 1-9 for Modules 1-4, 10-20 for
Extensions A-D, 21-24 for rules found in Phase 0) mapped onto the observed results.

Writes ``reports/gate<N>.json`` (command, exit status, parsed counts, duration, UTC timestamp per check) and
``reports/gate<N>.md``; full tool output goes to ``reports/logs/``. A check is PASS only when the tool's own
output says so — nothing is inferred or carried over from earlier runs.
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

from hwgov.cad.kicad import erc
from hwgov.cad.kicad_designs import DESIGNS
from hwgov.cad.openscad import EXPECTED_SHELLS, SCAD_MODELS, render
from hwgov.eda.formal import FORMAL_JOBS, FormalJob, run_sby
from hwgov.eda.lint import slang_lint
from hwgov.eda.manifest import AUDIT_FIXTURES, HWIC_GENERATED, RTL_TOPS
from hwgov.eda.synth import Profile, yosys_synth
from hwgov.sim.toolchain import compile_c, repo_root

ROOT = repo_root()
REPORTS = ROOT / "reports"
LOGS = REPORTS / "logs"
FIRMWARE = ROOT / "firmware" / "flexheg"
NETGW = ROOT / "netgw"
PY = sys.executable
TB_EXPORTS = ["hwgov_tb_config_init", "hwgov_tb_state_init", "hwgov_tb_admit"]

Outcome = tuple[bool, str, dict[str, object], str]  # ok, one-line summary, parsed details, full log
TestRef = tuple[str, str]  # (JUnit classname, test function)

_M1, _M2, _M3, _M4 = "tests.m1_awic", "tests.m2_flexheg", "tests.m3_boundary", "tests.m4_location_fab_ledger"

# Adversarial checklist (user specification, items 1-9) -> tests and SBY tasks that must all pass.
ADVERSARIAL: dict[int, tuple[str, list[TestRef], list[str]]] = {
    1: (
        "Arbitrary Q/K/V injection, gradient offload or activation readout is rejected or unreachable",
        [
            (f"{_M1}.test_rtl_awic", "test_illegal_opcodes_rejected_without_side_effects"),
            (f"{_M1}.test_rtl_awic", "test_out_token_is_zero_unless_valid"),
            (f"{_M1}.test_rtl_awic", "test_production_build_has_no_test_port"),
            (f"{_M1}.test_audit", "test_awic_production_passes_every_rule"),
            (f"{_M1}.test_audit", "test_vulnerable_fixtures_are_flagged"),
            (
                f"{_M1}.test_classifier_and_capacity",
                "test_authenticated_awic_has_negligible_residual_capacity",
            ),
            (f"{_M1}.test_hwic", "test_hwic_has_no_weight_load_path"),
        ],
        ["awic_core:prove", "awic_top:prove"],
    ),
    2: (
        "A single flipped weight bit fails hash authentication and locks the AWIC core",
        [
            (f"{_M1}.test_rtl_awic", "test_single_bit_weight_tamper_locks_core"),
            (f"{_M1}.test_rtl_awic", "test_wrong_length_image_locks"),
            (f"{_M1}.test_rtl_awic", "test_dft_test_mode_wipes_and_locks"),
        ],
        ["awic_weight_auth:prove", "awic_weight_auth:cover"],
    ),
    3: (
        "Missed quorum heartbeats or tamper trips force key zeroization / fail-closed bricking",
        [
            (f"{_M2}.test_rtl_flexheg", "test_missed_heartbeat_quorum_bricks_and_zeroizes"),
            (f"{_M2}.test_rtl_flexheg", "test_any_tamper_trip_drops_interlock_same_cycle"),
            (f"{_M2}.test_rtl_flexheg", "test_burned_brick_fuse_survives_power_cycle"),
            (f"{_M2}.test_firmware", "test_missed_heartbeat_quorum_bricks_and_zeroizes"),
            (f"{_M2}.test_firmware", "test_tamper_and_power_trips_brick"),
            (f"{_M2}.test_firmware", "test_heartbeat_requires_every_authority"),
            (f"{_M2}.test_firmware", "test_clock_moving_backwards_bricks"),
        ],
        ["flexheg_zeroize_fsm:prove", "flexheg_zeroize_fsm:cover"],
    ),
    4: (
        "Altered outputs / bypassed workloads are caught by recomputation and power/FLOP reconciliation",
        [
            (f"{_M3}.test_router_recompute", "test_altered_outputs_are_detected_deterministically"),
            (f"{_M3}.test_router_recompute", "test_surrogate_bypass_is_detected"),
            (f"{_M3}.test_router_recompute", "test_oracle_abuse_and_unreported_inference_are_detected"),
            (f"{_M3}.test_telemetry", "test_power_reconciliation_flags_hidden_load_and_under_reporting"),
            (f"{_M3}.test_telemetry", "test_flop_reconciliation_flags_undeclared_compute"),
        ],
        [],
    ),
    5: (
        "Firmware rollback and expired/replayed FLOP licences are rejected",
        [
            (f"{_M2}.test_firmware", "test_secure_boot_refuses_rolled_back_firmware"),
            (f"{_M2}.test_firmware", "test_firmware_rollback_rejected_by_monotonic_counter"),
            (f"{_M2}.test_firmware", "test_license_rejections"),
            (f"{_M2}.test_rtl_flexheg", "test_versions_advance_and_rollback_is_rejected"),
            (f"{_M2}.test_rtl_flexheg", "test_fuses_survive_reset_and_cannot_heal"),
        ],
        ["monotonic_counter:prove", "monotonic_counter:cover"],
    ),
    6: (
        "Bypassing the CPU-TEE classifier signature gate leaves the AWIC pipeline stalled",
        [
            (f"{_M1}.test_rtl_awic", "test_bad_tag_stalls_pipeline"),
            (f"{_M1}.test_rtl_awic", "test_ticket_under_wrong_key_rejected"),
            (f"{_M1}.test_rtl_awic", "test_ticket_is_bound_to_prompt"),
            (f"{_M1}.test_rtl_awic", "test_replayed_ticket_rejected"),
            (f"{_M1}.test_hwic", "test_hwic_still_requires_batch_authorization"),
            (
                f"{_M1}.test_classifier_and_capacity",
                "test_signature_does_not_transfer_between_batches_or_contexts",
            ),
            (f"{_M2}.test_firmware", "test_batch_authorization_rejections"),
        ],
        ["awic_batch_gate:prove", "awic_batch_gate:cover"],
    ),
    7: (
        "Reverse traffic fails in unidirectional mode; DiLoCo/CocktailSGD sync is throttled and alarmed",
        [
            (f"{_M3}.test_rtl_limiter", "test_unidirectional_mode_blocks_reverse_gradients"),
            (f"{_M3}.test_rtl_limiter", "test_training_sync_is_shaped_to_the_cap_and_alarmed"),
            (f"{_M3}.test_rtl_limiter", "test_window_needs_auth_and_spacing_and_reset_cannot_rearm"),
            (f"{_M3}.test_rtl_limiter", "test_randomized_cosim_matches_twin"),
        ],
        ["pod_rate_limiter:prove", "pod_rate_limiter:cover"],
    ),
    8: (
        "Spoofed inference telemetry (50 % duty training, omitted recomputation FLOPs) raises alerts",
        [
            (f"{_M3}.test_telemetry", "test_throttled_training_is_flagged"),
            (f"{_M3}.test_telemetry", "test_jittered_and_desynchronised_training_is_flagged"),
            (f"{_M3}.test_telemetry", "test_detection_does_not_hinge_on_network_or_synchrony"),
            (f"{_M4}.test_ledger", "test_recomputation_accounting"),
        ],
        [],
    ),
    9: (
        "Split-run training with non-certified initialisation fails the Proof-of-Training-Transcript check",
        [
            (f"{_M4}.test_training_proofs", "test_split_run_continuing_previous_weights_is_detected"),
            (f"{_M4}.test_training_proofs", "test_split_run_continuing_previous_data_order_is_detected"),
            (f"{_M4}.test_training_proofs", "test_spliced_weights_mid_run_fail_the_segment_rerun"),
        ],
        [],
    ),
}

_EA, _EB = "tests.ext_a_cycle_auth", "tests.ext_b_perimeter"
_EC, _ED = "tests.ext_c_treaty", "tests.ext_d_vcad"
_RTL_A, _FW_A, _E2E = f"{_EA}.test_rtl_cycle_auth", f"{_EA}.test_firmware_annexc", f"{_EA}.test_e2e_annexc"


def _all(module: str, *names: str) -> list[TestRef]:
    return [(module, name) for name in names]


# Extensions A-D (user specification items 10-20, plus 21-24 for rules found in Phase 0).
ADVERSARIAL.update(
    {
        10: (
            (
                "Exact-cycle stall (N cycles, then zero trailing ops), replayed authorization_id and "
                "wrong target_chip_id rejected, clean renewal recovery; no forged ACG1 is accepted on a "
                "stale MAC completion; used leases stay dead across power cycles (persisted window, gate "
                "floors)"
            ),
            [
                *_all(
                    _RTL_A,
                    "test_exact_cycle_stall_with_zero_trailing_ops",
                    "test_replay_wrong_chip_bad_mac_rejected_and_renewal_recovers",
                    "test_renewal_while_running_replaces_the_lease",
                    "test_randomized_lockstep_core_matches_twin",
                    "test_gate_refuses_to_lock_until_the_persisted_floors_are_restored",
                    "test_abandoned_mac_completion_never_validates_the_next_message",
                    "test_abort_on_the_last_tag_byte_does_not_swallow_the_next_message",
                ),
                *_all(
                    _FW_A,
                    "test_lease_grants_exactly_n_cycles_then_suspends_reversibly",
                    "test_lease_rejections",
                    "test_power_cycle_never_revives_a_consumed_lease_or_an_old_ruleset",
                    "test_lease_validity_end_on_the_secure_clock",
                    "test_store_failure_releases_no_gate_message_and_suspensions_fail_safe",
                ),
                *_all(
                    _E2E,
                    "test_signed_lease_to_silicon_to_signed_receipt",
                    "test_awic_freezes_exactly_when_the_lease_runs_out_and_resumes_on_renewal",
                    "test_power_cycling_processor_and_gate_keeps_every_used_lease_dead",
                ),
                (f"{_EA}.test_protocol", "test_replay_window_matches_a_naive_reference"),
            ],
            [
                "cycle_lease_core:prove",
                "cycle_lease_core:cover",
                "acg1_receiver:prove",
                "acg1_receiver:cover",
            ],
        ),
        11: (
            (
                "Physical tamper latches tamper_fused permanently and wipes firmware (also when sampled "
                "during, or followed by, a functional reset); expiry, Art. 8 suspension and quota exhaustion "
                "stay reversible; a suspension voids every lease issued before it, across power cycles"
            ),
            [
                *_all(
                    _RTL_A,
                    "test_tamper_fuses_irreversibly_and_survives_reset",
                    "test_tamper_latch_is_not_withdrawn_by_a_functional_reset",
                    "test_suspension_is_reversible_and_never_touches_the_fuse",
                    "test_quota_exhaustion_stalls_capabilities_but_not_serving",
                ),
                *_all(
                    _FW_A,
                    "test_suspension_is_reversible_and_tamper_is_not",
                    "test_heartbeat_absence_never_bricks_a_lease_device",
                    "test_suspension_voids_stockpiled_leases_also_across_power_cycles",
                ),
                (_E2E, "test_firmware_suspension_stalls_silicon_and_a_new_lease_resumes"),
            ],
            ["cycle_lease_core:prove", "cycle_lease_core:cover"],
        ),
        12: (
            (
                "Splitting 17 H100e across chassis (>25 Gbit/s aggregate over any star or chain of links, "
                "co-location, joint workloads) or >1,280 GB of memory is still a CCC; formation or any "
                "change of a CCC outside declared facilities is refused"
            ),
            _all(
                f"{_EB}.test_ccc",
                "test_h100e_tpp_and_thresholds_match_the_treaty_text",
                "test_tpp_takes_the_highest_precision_mode",
                "test_split_across_unlinked_remote_chassis_is_not_a_cluster",
                "test_seventeen_h100e_split_over_fast_links_is_a_ccc",
                "test_aggregate_bandwidth_counts_across_a_star_or_chain_of_slow_links",
                "test_co_location_and_joint_workloads_network_chassis_without_links",
                "test_memory_criterion_catches_low_compute_high_memory_clusters",
                "test_admission_controller_refuses_ccc_formation_outside_declared_facilities",
                "test_admission_compares_exact_chip_sets_not_rounded_descriptions",
            ),
            [],
        ),
        13: (
            (
                "Annex B.2: a 1-bit dataset/code/weight mutation fails the neutral verifier's check; "
                "perimeter traffic is authenticated and three-way metered; the auditor log detects tampering"
            ),
            _all(
                f"{_EB}.test_digital_perimeter",
                "test_rfc6962_inclusion_proofs_for_every_size_and_index",
                "test_one_bit_mutation_of_any_committed_shard_fails_the_spot_check",
                "test_published_result_binds_the_exact_commitment",
                "test_reconciled_traffic_and_spot_checks_through_the_gateways",
                "test_tampered_replayed_and_dropped_frames_are_caught",
                "test_traffic_bypassing_the_gateways_shows_up_on_the_tap",
                "test_forged_meter_reading_and_egress_budget",
                "test_handshake_rejects_an_unregistered_peer",
                "test_auditor_log_detects_edits_deletions_truncation_and_forks",
            ),
            [],
        ),
        14: (
            (
                "An unwhitelisted 1e22-1e24 training script, a missing/stale six-month certificate, a "
                "missing or sub-5 % tax attestation or an active suspension blocks Annex C renewal; leases "
                "name the registered device, expire, and cannot be stockpiled past a suspension"
            ),
            [
                *_all(
                    f"{_EC}.test_authz_server",
                    "test_compliant_provider_gets_verifiable_leases_with_fresh_ids",
                    "test_renewal_is_blocked_by_any_missing_precondition",
                    "test_whitelisted_monitored_run_with_both_approvals_is_authorized",
                    "test_suspensions_stall_chips_and_are_reversible",
                    "test_annex_a_findings_are_administrative_flags_that_drive_suspension",
                    "test_leases_cannot_be_stockpiled_or_outlive_a_suspension",
                    "test_lease_names_the_registered_device_id_never_a_requested_one",
                ),
                *_all(
                    f"{_EC}.test_whitelist",
                    "test_clean_script_with_matching_declaration_passes",
                    "test_unverifiable_or_unwhitelisted_code_fails",
                    "test_prohibited_or_unlisted_declared_techniques_fail",
                ),
            ],
            [],
        ),
        15: (
            (
                "Underutilised cores reported as IDLE, capacity shortfall against compute contracts and "
                "power beyond 700 W/H100e fail VCAD completeness; silicon never meters partial use as idle"
            ),
            [
                *_all(
                    f"{_ED}.test_accounting",
                    "test_appendix_a1_example_reproduces_exactly",
                    "test_ledger_rejects_malformed_rows",
                    "test_underutilised_cores_reported_as_idle_are_capabilities_and_contradict_the_silicon",
                    "test_capacity_shortfall_against_contracts_fails_completeness",
                    "test_power_beyond_700w_per_h100e_reveals_hidden_or_fake_idle_compute",
                ),
                *_all(
                    _RTL_A,
                    "test_underutilised_cores_are_never_metered_idle",
                    "test_randomized_meter_lockstep_and_receipt_mac",
                ),
                (f"{_EC}.test_registry", "test_power_screening_flags_undeclared_chips"),
            ],
            ["vcad_meter:prove", "vcad_meter:cover"],
        ),
        16: (
            (
                "Classifier/monitor training, RLAIF/scalable oversight, closed-loop tuning or missing "
                "public pre/post reports are reclassified CAPABILITIES_RND and fail the audit"
            ),
            [
                *_all(
                    f"{_ED}.test_classifier",
                    "test_goodharting_and_capability_externalities_are_capabilities",
                    "test_unknown_activities_default_to_capabilities",
                    "test_narrow_exceptions_remain_non_capabilities",
                ),
                (f"{_ED}.test_auditing", "test_reclassification_concentration_benchmarks_and_provenance"),
            ],
            [],
        ),
        17: (
            (
                "ZDR RL-environment generation, trained-on customer traffic and subsidised un-KYC'd "
                "inference are refused or billed as CAPABILITIES_RND and red-flagged; ZDR retains nothing"
            ),
            _all(
                f"{_EB}.test_zdr_and_lag",
                "test_zdr_rl_environment_generation_is_refused_or_billed_as_capabilities",
                "test_ai_companies_and_unverified_customers_cannot_use_zdr",
                "test_internal_zdr_is_capabilities_and_benign_traffic_is_served",
                "test_zdr_gate_retains_no_content",
                "test_trained_on_and_outsourced_external_inference_is_capabilities",
                "test_subsidised_unverified_external_inference_raises_red_flags",
            ),
            [],
        ),
        18: (
            (
                "A logging-code hash mismatch or a dropped/misclassified/under-reported canary job fails "
                "the integrity audit; a silent liveness canary raises the alarm"
            ),
            _all(
                f"{_EB}.test_canary",
                "test_canary_ids_are_secret_and_recognisable_only_by_the_auditor",
                "test_dropped_misclassified_and_underreported_canaries_fail_integrity",
                "test_logging_backdoor_is_caught_by_the_build_hash",
                "test_liveness_canary_silence_is_the_alarm",
            ),
            [],
        ),
        19: (
            (
                "Cap breach, lapsed biweekly disclosure or a checkpoint younger than the lag blocks "
                "CAPABILITIES_RND leases while verified external inference continues"
            ),
            [
                *_all(
                    f"{_EC}.test_authz_server",
                    "test_cap_breach_blocks_capabilities_but_not_external_inference",
                    "test_pool_is_exact_over_many_small_leases",
                    "test_capabilities_pool_is_bounded_by_wall_clock_capacity",
                    "test_lapsed_disclosure_blocks_capabilities_but_not_external_inference",
                    "test_authority_clears_only_checkpoints_older_than_the_lag",
                ),
                *_all(
                    f"{_EB}.test_zdr_and_lag",
                    "test_only_checkpoints_older_than_the_lag_are_cleared",
                    "test_backdated_forged_or_orphan_registrations_are_rejected",
                    "test_authority_rule_matches_the_silicon_twin_exhaustively",
                ),
                *_all(
                    _RTL_A,
                    "test_quota_exhaustion_stalls_capabilities_but_not_serving",
                    "test_young_checkpoint_is_blocked_for_internal_work",
                ),
                (_FW_A, "test_vcad_quota_mask_and_lag_in_the_firmware_mirror"),
                (f"{_ED}.test_disclosure", "test_each_tier_validates_exactly_at_its_level"),
            ],
            ["cycle_lease_core:prove"],
        ),
        20: (
            (
                "Final-run overhang vs reallocation, Cobb-Douglas limits alpha = 0 / 0.5 / 1, cap dial + "
                "error, 1e24 FLOP boundaries (Python ints and firmware u128)"
            ),
            [
                *_all(
                    f"{_ED}.test_pacing",
                    "test_cap_dial_plus_error_matches_the_published_arithmetic",
                    "test_cobb_douglas_limiting_cases_and_sensitivity",
                    "test_phantom_company_lag_bounds_the_milestone_delays",
                    "test_final_run_only_cap_builds_an_overhang_reallocation_does_not",
                    "test_alpha_zero_means_reallocation_cannot_slow_progress",
                    "test_internal_deployment_lag_slows_the_ai_rnd_feedback_loop",
                    "test_conditional_safety_case_cap_engages_only_at_its_trigger",
                    "test_reference_trajectories_are_data_with_provenance_not_a_reimplementation",
                ),
                (f"{_EC}.test_whitelist", "test_flop_tiers_at_and_around_every_threshold_in_exact_integers"),
                *_all(_FW_A, "test_u128_flop_tiers_in_firmware", "test_u128_h100e_hours_in_firmware"),
            ],
            [],
        ),
        21: (
            (
                "Supplement D attack 8: a training run above the 10 % cap is flagged; Supplement A/B error "
                "tables and error budgets reproduce exactly"
            ),
            _all(
                f"{_ED}.test_auditing",
                "test_attack8_training_run_cap_and_lag_designs",
                "test_published_aggregate_tables_reproduce_exactly",
                "test_error_budget_tracks_implemented_measures",
                "test_measure_matrix_matches_the_figure",
            ),
            [],
        ),
        22: (
            (
                "MIRI26 VII.3/VII.4: insufficient verification forces power-off (an order survives "
                "functional resets); resume needs a fresh quorum order for this facility; op_limits_gate "
                "grants nothing and powers nothing while off or unconfigured; the link latency floor never "
                "delivers early; both match their twins"
            ),
            _all(
                f"{_EB}.test_op_limits",
                "test_caps_round_down_and_are_clamped_by_the_synthesized_ceiling",
                "test_insufficient_verification_forces_power_off",
                "test_resume_requires_a_fresh_quorum_order_with_enough_confidence",
                "test_op_limits_gate_rtl_matches_the_twin_cycle_by_cycle",
                "test_power_off_survives_functional_resets_and_power_needs_a_configuration",
                "test_latency_floor_rounds_up_and_respects_the_synthesized_maximum",
                "test_link_latency_floor_rtl_matches_the_twin_and_never_delivers_early",
            ),
            [
                "op_limits_gate:prove",
                "op_limits_gate:prove_rate",
                "op_limits_gate:cover",
                "link_latency_floor:prove",
                "link_latency_floor:cover",
            ],
        ),
        23: (
            (
                "Cross-layer golden vectors: Python, Rust (cargo test golden_vectors) and RTL agree "
                "bit-for-bit on ACL1/ACG1/SUS1/RCP1 layouts, MACs and signatures"
            ),
            [
                *_all(
                    f"{_EA}.test_schema_consistency",
                    "test_acg1_package_matches_schema",
                    "test_rcp1_package_matches_schema",
                    "test_enum_package_matches_schema",
                    "test_core_reject_codes_match_the_twin",
                    "test_python_codecs_place_every_field_at_its_schema_offset",
                    "test_schema_loader_rejects_gaps_and_enum_drift",
                    "test_golden_files_are_reproducible_and_committed",
                ),
                (_RTL_A, "test_golden_acg1_messages_verify_in_silicon"),
                *_all(
                    f"{_EA}.test_protocol",
                    "test_lease_constraints",
                    "test_profiles_and_quorum",
                    "test_enum_fields_only_take_defined_codes",
                    "test_gate_message_tag_is_bound_to_key_and_body",
                    "test_receipt_countersignature_and_deltas",
                ),
            ],
            [],
        ),
        24: (
            (
                "Tier-5 disclosures: silicon receipts from every registered chip reconcile with the "
                "disclosure under verifier-anchored ratios and a ZK-committed ledger proves the bucket "
                "totals; relabelled, inflated, omitted, forged or tampered evidence fails; samples cannot "
                "be ground"
            ),
            _all(
                f"{_ED}.test_disclosure",
                "test_tier5_validates_with_receipts_and_zk_ledger",
                "test_tier5_catches_relabelled_capabilities_and_inflated_idle",
                "test_tier5_catches_missing_forged_and_reordered_receipts",
                "test_tier5_binds_receipts_to_the_period_and_to_the_previous_closing",
                "test_tier5_requires_every_registered_chip_and_verifier_anchored_ratios",
                "test_tier5_rejects_a_tampered_zk_opening",
                "test_auditor_spot_check_opens_exactly_one_committed_workload",
                "test_tier1_rejects_inconsistent_or_cherry_picked_content",
                "test_sample_cannot_be_ground_through_the_name_or_a_late_population",
                "test_signatures_bind_content_and_roles",
            ),
            [],
        ),
    }
)


@dataclass
class CheckResult:
    gate: int
    name: str
    command: str
    status: str  # PASS | FAIL | ERROR
    summary: str
    seconds: float
    started_utc: str
    details: dict[str, object] = field(default_factory=dict)
    log: str = ""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _run(cmd: list[str], cwd: Path = ROOT, timeout: int = 7200) -> tuple[int, str]:
    proc = subprocess.run(  # noqa: S603 - fixed tool invocations assembled in this module
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout + proc.stderr


def _write_log(name: str, text: str) -> str:
    LOGS.mkdir(parents=True, exist_ok=True)
    path = LOGS / f"{name}.log"
    path.write_text(text, encoding="utf-8")
    return path.relative_to(ROOT).as_posix()


def timed(gate: int, name: str, command: str, body: Callable[[], Outcome]) -> CheckResult:
    """Run one check; an exception is recorded as ERROR (never as a pass)."""
    started, t0 = _now(), time.monotonic()
    try:
        ok, summary, details, log = body()
        status = "PASS" if ok else "FAIL"
    except Exception as exc:  # every failure mode is recorded, never propagated
        summary, details, log, status = f"{type(exc).__name__}: {exc}", {}, repr(exc), "ERROR"
    result = CheckResult(
        gate, name, command, status, summary, round(time.monotonic() - t0, 1), started, details
    )
    result.log = _write_log(f"gate{gate}_{name}", log)
    print(f"[gate {gate}] {name:28s} {status:5s} {summary}", flush=True)  # noqa: T201 - progress output
    return result


def cargo_warnings(output: str) -> int:
    return sum(1 for line in output.splitlines() if line.startswith("warning:") and "generated" not in line)


# ---------------------------------------------------------------------------------------------- gate 1


def check_slang() -> Outcome:
    rows: list[dict[str, object]] = []
    log: list[str] = []
    errors = warnings = 0
    for top in (*RTL_TOPS, *HWIC_GENERATED, *AUDIT_FIXTURES):
        rep = slang_lint(top)
        errors, warnings = errors + rep.errors, warnings + rep.warnings
        rows.append(
            {"top": top.name, "defines": list(top.defines), "errors": rep.errors, "warnings": rep.warnings}
        )
        log.append(f"== {top.name} {list(top.defines)}\n{rep.output}")
    summary = f"{len(rows)} tops, {errors} errors, {warnings} warnings"
    return errors == warnings == 0, summary, {"tops": rows}, "\n".join(log)


def check_synth(profile: Profile) -> Outcome:
    rows: list[dict[str, object]] = []
    log: list[str] = []
    failing = warnings = 0
    for top in (*RTL_TOPS, *HWIC_GENERATED):
        if not (top.synth_xilinx if profile == "xilinx" else top.synth_generic):
            continue
        rep = yosys_synth(top, profile)
        failing += int(not rep.clean)
        warnings += len(rep.warnings)
        rows.append(
            {
                "top": top.name,
                "defines": list(top.defines),
                "ok": rep.ok,
                "warnings": len(rep.warnings),
                "cells": rep.cells.get("cells", 0),
                "error": rep.error,
            }
        )
        log.append(
            f"== {top.name} {list(top.defines)} ok={rep.ok} log={rep.log_path}\n" + "\n".join(rep.warnings)
        )
    return (
        failing == 0,
        f"{len(rows)} tops, {failing} failing, {warnings} warnings",
        {"tops": rows},
        "\n".join(log),
    )


def check_command(
    cmd: list[str], cwd: Path = ROOT, clean: Callable[[int, str], bool] | None = None
) -> Outcome:
    rc, out = _run(cmd, cwd)
    ok = clean(rc, out) if clean else rc == 0
    tail = out.strip().splitlines()[-1] if out.strip() else ""
    return ok, f"rc={rc}; {tail[:110]}", {"returncode": rc}, out


def check_cargo(args: list[str]) -> Outcome:
    rc, out = _run(["cargo", *args], FIRMWARE)
    warnings = cargo_warnings(out)
    return (
        rc == 0 and warnings == 0,
        f"rc={rc}; {warnings} warnings",
        {"returncode": rc, "warnings": warnings},
        out,
    )


_MYPY_OK = re.compile(r"Success: no issues found in (\d+) source files")


def check_mypy() -> Outcome:
    rc, out = _run([PY, "-m", "mypy", "src", "tests", "tools/verify.py"])
    match = _MYPY_OK.search(out)
    files = int(match.group(1)) if match else -1
    return (
        rc == 0 and match is not None,
        f"rc={rc}; {files} files clean",
        {"returncode": rc, "files": files},
        out,
    )


def check_msvc() -> Outcome:
    build = ROOT / "build" / "netgw"
    exe = compile_c([NETGW / "test_tb_core.c"], [NETGW], build / "test_tb_core.exe")
    dll = compile_c([NETGW / "tb_dll.c"], [NETGW], build / "tb_core.dll", shared=True, exports=TB_EXPORTS)
    warnings = exe.warning_count + dll.warning_count
    return (
        warnings == 0,
        f"2 translation units, {warnings} warnings",
        {"warnings": warnings},
        exe.diagnostics + dll.diagnostics,
    )


def check_openscad() -> Outcome:
    rows: list[dict[str, object]] = []
    log: list[str] = []
    good = 0
    for model in SCAD_MODELS:
        res = render(model)
        shells = res.stl.shells if res.stl else -1
        ok = res.returncode == 0 and not res.warnings and res.stl is not None and res.stl.ok
        ok = ok and shells == EXPECTED_SHELLS[model]
        good += int(ok)
        rows.append(
            {"model": model, "returncode": res.returncode, "warnings": len(res.warnings), "shells": shells}
        )
        log.append(f"== {model}\n{res.log}")
    return (
        good == len(rows),
        f"{good}/{len(rows)} models render cleanly as valid solids",
        {"models": rows},
        "\n".join(log),
    )


def check_kicad() -> Outcome:
    rows: list[dict[str, object]] = []
    log: list[str] = []
    violations = good = 0
    for design in DESIGNS:
        res = erc(design)
        violations += len(res.violations)
        good += int(
            res.returncode == 0 and not res.violations and res.netlist_ok and not res.connectivity_mismatches
        )
        rows.append(
            {
                "design": res.design,
                "returncode": res.returncode,
                "violations": len(res.violations),
                "nets": res.nets,
                "netlist_ok": res.netlist_ok,
            }
        )
        log.append(f"== {res.design}\n{res.log}")
    summary = f"{good}/{len(rows)} schematics clean, {violations} ERC violations"
    return good == len(rows), summary, {"designs": rows}, "\n".join(log)


def gate1_checks() -> list[tuple[str, str, Callable[[], Outcome]]]:
    return [
        ("slang", "pyslang -Weverything (hwgov.eda.lint) on every RTL top", check_slang),
        ("yosys_generic", "yowasp-yosys synth + check -assert + no-latch", lambda: check_synth("generic")),
        ("yosys_xilinx", "yowasp-yosys synth_xilinx -family xc7", lambda: check_synth("xilinx")),
        (
            "ruff_check",
            "python -m ruff check src tests tools",
            lambda: check_command([PY, "-m", "ruff", "check", "src", "tests", "tools"]),
        ),
        (
            "ruff_format",
            "python -m ruff format --check src tests tools",
            lambda: check_command([PY, "-m", "ruff", "format", "--check", "src", "tests", "tools"]),
        ),
        ("mypy", "python -m mypy src tests tools/verify.py", check_mypy),
        ("cargo_build", "cargo build --release", lambda: check_cargo(["build", "--release"])),
        (
            "cargo_build_no_std",
            "cargo build --release --no-default-features --lib",
            lambda: check_cargo(["build", "--release", "--no-default-features", "--lib"]),
        ),
        (
            "cargo_clippy",
            "cargo clippy --all-targets -- -D warnings",
            lambda: check_cargo(["clippy", "--all-targets", "--", "-D", "warnings"]),
        ),
        ("cargo_fmt", "cargo fmt --check", lambda: check_cargo(["fmt", "--check"])),
        ("msvc_c", "cl /std:c11 /W4 /WX netgw/test_tb_core.c netgw/tb_dll.c", check_msvc),
        ("openscad", "openscad --hardwarnings -o <model>.stl + STL validator", check_openscad),
        ("kicad_erc", "kicad-cli sch erc --severity-all + netlist export/compare", check_kicad),
    ]


# ---------------------------------------------------------------------------------------------- gate 2


def parse_junit(path: Path) -> tuple[dict[str, int], dict[TestRef, list[str]]]:
    """Totals and per-(classname, function) outcomes from a pytest JUnit XML file."""
    root = ET.parse(path).getroot()  # noqa: S314 - our own pytest output, not untrusted XML
    totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    outcomes: dict[TestRef, list[str]] = {}
    kinds = {
        "failure": ("failed", "failures"),
        "error": ("error", "errors"),
        "skipped": ("skipped", "skipped"),
    }
    for case in root.iter("testcase"):
        totals["tests"] += 1
        outcome = "passed"
        for child in case:
            if child.tag in kinds:
                outcome, bucket = kinds[child.tag]
                totals[bucket] += 1
        key = (case.get("classname", ""), case.get("name", "").split("[")[0])
        outcomes.setdefault(key, []).append(outcome)
    return totals, outcomes


@dataclass
class Gate2State:
    outcomes: dict[TestRef, list[str]] = field(default_factory=dict)
    sby: dict[str, str] = field(default_factory=dict)


def check_pytest(state: Gate2State) -> Outcome:
    junit = REPORTS / "pytest-junit.xml"
    rc, out = _run(
        [PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={junit}"], timeout=14_400
    )
    totals, found = parse_junit(junit)
    state.outcomes.update(found)
    passed = totals["tests"] - totals["failures"] - totals["errors"] - totals["skipped"]
    failures, errors, skipped = totals["failures"], totals["errors"], totals["skipped"]
    summary = f"{passed} passed, {failures} failed, {errors} errors, {skipped} skipped"
    return rc == 0 and totals["failures"] == totals["errors"] == 0, summary, dict(totals), out


def check_cargo_test() -> Outcome:
    rc, out = _run(["cargo", "test", "--release"], FIRMWARE)
    counts = re.findall(r"test result: \w+\. (\d+) passed; (\d+) failed", out)
    passed, failed = sum(int(p) for p, _ in counts), sum(int(f) for _, f in counts)
    return (
        rc == 0 and failed == 0,
        f"{passed} passed, {failed} failed",
        {"passed": passed, "failed": failed},
        out,
    )


def check_native_c() -> Outcome:
    exe = compile_c([NETGW / "test_tb_core.c"], [NETGW], ROOT / "build" / "netgw" / "test_tb_core.exe")
    rc, out = _run([str(exe.output)])
    match = re.search(r"TB_CORE_TESTS passed=(\d+) failed=(\d+)", out)
    passed, failed = (int(match.group(1)), int(match.group(2))) if match else (0, -1)
    return (
        rc == 0 and failed == 0,
        f"{passed} passed, {failed} failed",
        {"passed": passed, "failed": failed},
        out,
    )


def check_formal(job: FormalJob, task: str, state: Gate2State) -> Outcome:
    res = run_sby(job, task)
    state.sby[f"{res.job}:{res.task}"] = res.status
    return (
        res.status == "PASS",
        f"{res.status} ({res.seconds:.0f} s)",
        {"workdir": res.workdir},
        "\n".join(res.summary),
    )


def check_adversarial(state: Gate2State) -> Outcome:
    rows: list[dict[str, object]] = []
    lines: list[str] = []
    covered = 0
    for item, (claim, tests, proofs) in sorted(ADVERSARIAL.items()):
        test_states = {f"{m}::{f}": state.outcomes.get((m, f), ["missing"]) for m, f in tests}
        proof_states = {p: state.sby.get(p, "missing") for p in proofs}
        ok = all(all(o == "passed" for o in s) for s in test_states.values())
        ok = ok and all(v == "PASS" for v in proof_states.values())
        covered += int(ok)
        cases = sum(len(s) for s in test_states.values())
        rows.append({"item": item, "claim": claim, "ok": ok, "tests": test_states, "proofs": proof_states})
        lines.append(
            f"{item}. {'PASS' if ok else 'FAIL'} - {claim} ({cases} test cases, {len(proofs)} proofs)"
        )
    return (
        covered == len(ADVERSARIAL),
        f"{covered}/{len(ADVERSARIAL)} items covered by passing tests/proofs",
        {"items": rows},
        "\n".join(lines),
    )


def run_gate2(skip_formal: bool, formal_only: bool) -> list[CheckResult]:
    state = Gate2State()
    results: list[CheckResult] = []
    if not formal_only:
        results.append(
            timed(
                2,
                "pytest",
                "python -m pytest -q --junitxml reports/pytest-junit.xml",
                lambda: check_pytest(state),
            )
        )
        results.append(timed(2, "cargo_test", "cargo test --release", check_cargo_test))
        results.append(timed(2, "native_tb_core", "build/netgw/test_tb_core.exe", check_native_c))
    if not skip_formal:
        for job in FORMAL_JOBS:
            for task in job.tasks:
                results.append(
                    timed(
                        2,
                        f"sby_{job.name}_{task}",
                        f"sby -f formal/{job.name}.sby {task}",
                        partial(check_formal, job, task, state),
                    )
                )
    if not formal_only and not skip_formal:
        results.append(
            timed(
                2,
                f"adversarial_1_{max(ADVERSARIAL)}",
                f"map items 1-{max(ADVERSARIAL)} onto JUnit + SBY results",
                lambda: check_adversarial(state),
            )
        )
    return results


# ---------------------------------------------------------------------------------------------- output


def toolchain_versions() -> dict[str, str]:
    versions = {"python": platform.python_version(), "platform": platform.platform()}
    for name, cmd in {"cargo": ["cargo", "--version"], "rustc": ["rustc", "--version"]}.items():
        try:
            versions[name] = _run(cmd, timeout=120)[1].strip()
        except OSError as exc:
            versions[name] = f"unavailable: {exc}"
    return versions


def write_reports(gate: int, results: list[CheckResult], environment: Mapping[str, str]) -> None:
    REPORTS.mkdir(exist_ok=True)
    generated = _now()
    doc = {
        "gate": gate,
        "generated_utc": generated,
        "environment": dict(environment),
        "checks": [asdict(r) for r in results],
    }
    (REPORTS / f"gate{gate}.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
    lines = [
        f"# Gate {gate} results",
        "",
        f"Generated {generated} by `python tools/verify.py --gate {gate}`. Status values come from the",
        f"tools' own output; full logs are in `reports/logs/`, parsed counts in `reports/gate{gate}.json`.",
        "",
        "| Check | Command | Status | Observed | Seconds |",
        "|---|---|---|---|---|",
    ]
    lines += [f"| {r.name} | `{r.command}` | {r.status} | {r.summary} | {r.seconds} |" for r in results]
    (REPORTS / f"gate{gate}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Gate 1 or Gate 2 of the verification protocol")
    parser.add_argument("--gate", type=int, choices=(1, 2), required=True)
    parser.add_argument("--only", default="", help="comma-separated Gate 1 check names")
    parser.add_argument("--skip-formal", action="store_true")
    parser.add_argument("--formal-only", action="store_true")
    args = parser.parse_args(argv)
    environment = toolchain_versions()
    if args.gate == 1:
        wanted = {n for n in args.only.split(",") if n}
        results = [timed(1, n, c, b) for n, c, b in gate1_checks() if not wanted or n in wanted]
    else:
        results = run_gate2(args.skip_formal, args.formal_only)
    write_reports(args.gate, results, environment)
    failed = [r.name for r in results if r.status != "PASS"]
    verdict = f"gate {args.gate}: {len(results) - len(failed)}/{len(results)} checks PASS"
    print(verdict + (f"; failing: {failed}" if failed else ""))  # noqa: T201 - CLI output
    return 0 if not failed else 1
