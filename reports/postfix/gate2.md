# Gate 2 results

Generated 2026-12-03T17:39:14+00:00 by `python tools/verify.py --gate 2`. Status values come from the
tools' own output; full logs are in `reports/logs/`, parsed counts in `reports/gate2.json`.

| Check | Command | Status | Observed | Seconds |
|---|---|---|---|---|
| gate_level | `yosys equiv_make/equiv_simple/equiv_induct/equiv_status -assert + overhead (reports/gate_level.md)` | PASS | cycle_auth_gate 11089/11089, vcad_hw_telemetry 11447/11447, verif_native_tile 2294/2294 pairs proven; leaves: cycle_auth_gate/sha256_core 2638/2638, vcad_hw_telemetry/sha256_core 2638/2638, verif_native_tile/fp32_add 408/408, verif_native_tile/fp32_from_int 34/34; 4/4 planted edits rejected | 1180.2 |
| pytest | `python -m pytest -q --junitxml reports/pytest-junit.xml` | PASS | 663 passed, 0 failed, 0 errors, 0 skipped | 1859.7 |
| cargo_test | `cargo test --release` | PASS | 34 passed, 0 failed | 11.8 |
| gatesim_test | `cargo test --release --offline (tools/gatesim)` | PASS | 5 passed, 0 failed | 7.8 |
| zk_vcad_test | `cargo test --release --offline (tools/zk_vcad)` | PASS | 21 passed, 0 failed | 16.0 |
| zk_vcad_bench | `zk-vcad bench 12 2 64 40 5 (reports/zk_vcad_bench.md)` | PASS | quota: 24864 B, prove 144 ms, verify 84 ms; lag: 126720 B, prove 861 ms, verify 448 ms | 8.1 |
| native_tb_core | `build/netgw/test_tb_core.exe` | PASS | 29 passed, 0 failed | 8.4 |
| power_calibration | `hwgov.power.calibrator on the calibration set (reports/power_calibration.md)` | PASS | 100 windows; selected iteration 3; held-out median 0.36 % (max 1.82 %); nameplate 27.0 %; hidden-training residual disguised +108.3 %, fake-idle +486.7 % (tolerance 6 %) | 15.3 |
| lean_contracts | `lake build + #print axioms (formal/contracts)` | PASS | 20 root theorems, standard axioms only | 76.0 |
| smt_contracts | `z3 -smt2 -in < formal/contracts/smt/*.smt2` | PASS | 21/21 checks as expected | 24.2 |
| sby_awic_weight_auth_prove | `sby -f formal/awic_weight_auth.sby prove` | PASS | PASS (12 s) | 11.6 |
| sby_awic_weight_auth_cover | `sby -f formal/awic_weight_auth.sby cover` | PASS | PASS (8 s) | 7.6 |
| sby_awic_batch_gate_prove | `sby -f formal/awic_batch_gate.sby prove` | PASS | PASS (8 s) | 8.2 |
| sby_awic_batch_gate_cover | `sby -f formal/awic_batch_gate.sby cover` | PASS | PASS (19 s) | 18.7 |
| sby_awic_core_prove | `sby -f formal/awic_core.sby prove` | PASS | PASS (15 s) | 14.9 |
| sby_awic_core_cover | `sby -f formal/awic_core.sby cover` | PASS | PASS (103 s) | 103.2 |
| sby_awic_top_prove | `sby -f formal/awic_top.sby prove` | PASS | PASS (25 s) | 25.2 |
| sby_flexheg_zeroize_fsm_prove | `sby -f formal/flexheg_zeroize_fsm.sby prove` | PASS | PASS (10 s) | 9.7 |
| sby_flexheg_zeroize_fsm_cover | `sby -f formal/flexheg_zeroize_fsm.sby cover` | PASS | PASS (8 s) | 7.7 |
| sby_monotonic_counter_prove | `sby -f formal/monotonic_counter.sby prove` | PASS | PASS (10 s) | 9.8 |
| sby_monotonic_counter_cover | `sby -f formal/monotonic_counter.sby cover` | PASS | PASS (9 s) | 8.7 |
| sby_pod_rate_limiter_prove | `sby -f formal/pod_rate_limiter.sby prove` | PASS | PASS (246 s) | 246.3 |
| sby_pod_rate_limiter_cover | `sby -f formal/pod_rate_limiter.sby cover` | PASS | PASS (9 s) | 8.7 |
| sby_cycle_lease_core_prove | `sby -f formal/cycle_lease_core.sby prove` | PASS | PASS (81 s) | 80.7 |
| sby_cycle_lease_core_cover | `sby -f formal/cycle_lease_core.sby cover` | PASS | PASS (12 s) | 11.7 |
| sby_cycle_auth_gate_prove | `sby -f formal/cycle_auth_gate.sby prove` | PASS | PASS (7 s) | 7.0 |
| sby_cycle_auth_gate_cover | `sby -f formal/cycle_auth_gate.sby cover` | PASS | PASS (7 s) | 7.5 |
| sby_acg1_receiver_prove | `sby -f formal/acg1_receiver.sby prove` | PASS | PASS (8 s) | 8.3 |
| sby_acg1_receiver_cover | `sby -f formal/acg1_receiver.sby cover` | PASS | PASS (10 s) | 9.5 |
| sby_vcad_meter_prove | `sby -f formal/vcad_meter.sby prove` | PASS | PASS (278 s) | 277.5 |
| sby_vcad_meter_cover | `sby -f formal/vcad_meter.sby cover` | PASS | PASS (9 s) | 8.9 |
| sby_link_latency_floor_prove | `sby -f formal/link_latency_floor.sby prove` | PASS | PASS (9 s) | 9.5 |
| sby_link_latency_floor_cover | `sby -f formal/link_latency_floor.sby cover` | PASS | PASS (4 s) | 4.0 |
| sby_op_limits_gate_prove | `sby -f formal/op_limits_gate.sby prove` | PASS | PASS (4 s) | 3.9 |
| sby_op_limits_gate_prove_rate | `sby -f formal/op_limits_gate.sby prove_rate` | PASS | PASS (503 s) | 502.5 |
| sby_op_limits_gate_cover | `sby -f formal/op_limits_gate.sby cover` | PASS | PASS (8 s) | 7.9 |
| sby_guaranteeable_mem_ctrl_prove | `sby -f formal/guaranteeable_mem_ctrl.sby prove` | PASS | PASS (10 s) | 10.0 |
| sby_guaranteeable_mem_ctrl_cover | `sby -f formal/guaranteeable_mem_ctrl.sby cover` | PASS | PASS (13 s) | 12.6 |
| sby_conf_net_logger_prove | `sby -f formal/conf_net_logger.sby prove` | PASS | PASS (6 s) | 6.0 |
| sby_conf_net_logger_cover | `sby -f formal/conf_net_logger.sby cover` | PASS | PASS (8 s) | 8.0 |
| sby_act_tile_prove | `sby -f formal/act_tile.sby prove` | PASS | PASS (169 s) | 169.0 |
| sby_act_tile_cover | `sby -f formal/act_tile.sby cover` | PASS | PASS (7 s) | 6.6 |
| sby_verif_native_tile_prove | `sby -f formal/verif_native_tile.sby prove` | PASS | PASS (9 s) | 9.5 |
| sby_verif_native_tile_cover | `sby -f formal/verif_native_tile.sby cover` | PASS | PASS (53 s) | 52.7 |
| sby_gov_compose_prove | `sby -f formal/gov_compose.sby prove` | PASS | PASS (18 s) | 17.7 |
| sby_gov_compose_cover | `sby -f formal/gov_compose.sby cover` | PASS | PASS (38 s) | 37.8 |
| adversarial_1_34 | `map items 1-34 onto JUnit + SBY results` | PASS | 34/34 items covered by passing tests/proofs | 0.0 |
