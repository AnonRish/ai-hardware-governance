# Gate 2 results

Generated 2026-11-28T03:58:18+00:00 by `python tools/verify.py --gate 2`. Status values come from the
tools' own output; full logs are in `reports/logs/`, parsed counts in `reports/gate2.json`.

| Check | Command | Status | Observed | Seconds |
|---|---|---|---|---|
| gate_level | `yosys equiv_make/equiv_simple/equiv_induct/equiv_status -assert + overhead (reports/gate_level.md)` | PASS | cycle_auth_gate 11089/11089, vcad_hw_telemetry 11447/11447, verif_native_tile 2294/2294 pairs proven; leaves: cycle_auth_gate/sha256_core 2638/2638, vcad_hw_telemetry/sha256_core 2638/2638, verif_native_tile/fp32_add 408/408, verif_native_tile/fp32_from_int 34/34; 3/3 planted edits rejected | 2038.4 |
| pytest | `python -m pytest -q --junitxml reports/pytest-junit.xml` | PASS | 641 passed, 0 failed, 0 errors, 0 skipped | 1582.4 |
| cargo_test | `cargo test --release` | PASS | 33 passed, 0 failed | 9.4 |
| gatesim_test | `cargo test --release --offline (tools/gatesim)` | PASS | 5 passed, 0 failed | 6.7 |
| zk_vcad_test | `cargo test --release --offline (tools/zk_vcad)` | PASS | 20 passed, 0 failed | 8.8 |
| zk_vcad_bench | `zk-vcad bench 12 2 64 40 5 (reports/zk_vcad_bench.md)` | PASS | quota: 24864 B, prove 85 ms, verify 48 ms; lag: 126720 B, prove 408 ms, verify 213 ms | 4.2 |
| native_tb_core | `build/netgw/test_tb_core.exe` | PASS | 29 passed, 0 failed | 7.5 |
| power_calibration | `hwgov.power.calibrator on the calibration set (reports/power_calibration.md)` | PASS | 100 windows; selected iteration 3; held-out median 0.36 % (max 1.82 %); nameplate 27.0 % | 7.8 |
| lean_contracts | `lake build + #print axioms (formal/contracts)` | PASS | 20 root theorems, standard axioms only | 75.2 |
| smt_contracts | `z3 -smt2 -in < formal/contracts/smt/*.smt2` | PASS | 21/21 checks as expected | 22.8 |
| sby_awic_weight_auth_prove | `sby -f formal/awic_weight_auth.sby prove` | PASS | PASS (9 s) | 9.4 |
| sby_awic_weight_auth_cover | `sby -f formal/awic_weight_auth.sby cover` | PASS | PASS (9 s) | 8.5 |
| sby_awic_batch_gate_prove | `sby -f formal/awic_batch_gate.sby prove` | PASS | PASS (11 s) | 11.0 |
| sby_awic_batch_gate_cover | `sby -f formal/awic_batch_gate.sby cover` | PASS | PASS (26 s) | 26.4 |
| sby_awic_core_prove | `sby -f formal/awic_core.sby prove` | PASS | PASS (15 s) | 15.4 |
| sby_awic_core_cover | `sby -f formal/awic_core.sby cover` | PASS | PASS (94 s) | 94.2 |
| sby_awic_top_prove | `sby -f formal/awic_top.sby prove` | PASS | PASS (24 s) | 23.7 |
| sby_flexheg_zeroize_fsm_prove | `sby -f formal/flexheg_zeroize_fsm.sby prove` | PASS | PASS (8 s) | 8.3 |
| sby_flexheg_zeroize_fsm_cover | `sby -f formal/flexheg_zeroize_fsm.sby cover` | PASS | PASS (9 s) | 8.8 |
| sby_monotonic_counter_prove | `sby -f formal/monotonic_counter.sby prove` | PASS | PASS (11 s) | 11.3 |
| sby_monotonic_counter_cover | `sby -f formal/monotonic_counter.sby cover` | PASS | PASS (7 s) | 7.5 |
| sby_pod_rate_limiter_prove | `sby -f formal/pod_rate_limiter.sby prove` | PASS | PASS (207 s) | 207.2 |
| sby_pod_rate_limiter_cover | `sby -f formal/pod_rate_limiter.sby cover` | PASS | PASS (9 s) | 8.6 |
| sby_cycle_lease_core_prove | `sby -f formal/cycle_lease_core.sby prove` | PASS | PASS (115 s) | 115.2 |
| sby_cycle_lease_core_cover | `sby -f formal/cycle_lease_core.sby cover` | PASS | PASS (22 s) | 21.6 |
| sby_cycle_auth_gate_prove | `sby -f formal/cycle_auth_gate.sby prove` | PASS | PASS (20 s) | 19.8 |
| sby_cycle_auth_gate_cover | `sby -f formal/cycle_auth_gate.sby cover` | PASS | PASS (10 s) | 10.3 |
| sby_acg1_receiver_prove | `sby -f formal/acg1_receiver.sby prove` | PASS | PASS (11 s) | 11.3 |
| sby_acg1_receiver_cover | `sby -f formal/acg1_receiver.sby cover` | PASS | PASS (23 s) | 22.7 |
| sby_vcad_meter_prove | `sby -f formal/vcad_meter.sby prove` | PASS | PASS (320 s) | 319.9 |
| sby_vcad_meter_cover | `sby -f formal/vcad_meter.sby cover` | PASS | PASS (10 s) | 10.5 |
| sby_link_latency_floor_prove | `sby -f formal/link_latency_floor.sby prove` | PASS | PASS (14 s) | 13.9 |
| sby_link_latency_floor_cover | `sby -f formal/link_latency_floor.sby cover` | PASS | PASS (8 s) | 8.1 |
| sby_op_limits_gate_prove | `sby -f formal/op_limits_gate.sby prove` | PASS | PASS (10 s) | 10.0 |
| sby_op_limits_gate_prove_rate | `sby -f formal/op_limits_gate.sby prove_rate` | PASS | PASS (523 s) | 523.2 |
| sby_op_limits_gate_cover | `sby -f formal/op_limits_gate.sby cover` | PASS | PASS (9 s) | 9.5 |
| sby_guaranteeable_mem_ctrl_prove | `sby -f formal/guaranteeable_mem_ctrl.sby prove` | PASS | PASS (12 s) | 12.1 |
| sby_guaranteeable_mem_ctrl_cover | `sby -f formal/guaranteeable_mem_ctrl.sby cover` | PASS | PASS (19 s) | 18.6 |
| sby_conf_net_logger_prove | `sby -f formal/conf_net_logger.sby prove` | PASS | PASS (11 s) | 11.0 |
| sby_conf_net_logger_cover | `sby -f formal/conf_net_logger.sby cover` | PASS | PASS (11 s) | 10.6 |
| sby_act_tile_prove | `sby -f formal/act_tile.sby prove` | PASS | PASS (204 s) | 204.5 |
| sby_act_tile_cover | `sby -f formal/act_tile.sby cover` | PASS | PASS (8 s) | 8.0 |
| sby_verif_native_tile_prove | `sby -f formal/verif_native_tile.sby prove` | PASS | PASS (12 s) | 12.1 |
| sby_verif_native_tile_cover | `sby -f formal/verif_native_tile.sby cover` | PASS | PASS (193 s) | 193.4 |
| sby_gov_compose_prove | `sby -f formal/gov_compose.sby prove` | PASS | PASS (37 s) | 37.3 |
| sby_gov_compose_cover | `sby -f formal/gov_compose.sby cover` | PASS | PASS (73 s) | 73.0 |
| adversarial_1_34 | `map items 1-34 onto JUnit + SBY results` | PASS | 34/34 items covered by passing tests/proofs | 0.0 |
