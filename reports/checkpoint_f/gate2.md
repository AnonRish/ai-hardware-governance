# Gate 2 results

Generated 2026-11-26T18:44:41+00:00 by `python tools/verify.py --gate 2`. Status values come from the
tools' own output; full logs are in `reports/logs/`, parsed counts in `reports/gate2.json`.

| Check | Command | Status | Observed | Seconds |
|---|---|---|---|---|
| pytest | `python -m pytest -q --junitxml reports/pytest-junit.xml` | PASS | 570 passed, 0 failed, 0 errors, 0 skipped | 2642.3 |
| cargo_test | `cargo test --release` | PASS | 33 passed, 0 failed | 10.2 |
| gatesim_test | `cargo test --release --offline (tools/gatesim)` | PASS | 5 passed, 0 failed | 9.5 |
| native_tb_core | `build/netgw/test_tb_core.exe` | PASS | 29 passed, 0 failed | 8.7 |
| power_calibration | `hwgov.power.calibrator on the calibration set (reports/power_calibration.md)` | PASS | 100 windows; selected iteration 3; held-out median 0.36 % (max 1.82 %); nameplate 27.0 % | 8.5 |
| lean_contracts | `lake build + #print axioms (formal/contracts)` | PASS | 20 root theorems, standard axioms only | 68.8 |
| smt_contracts | `z3 -smt2 -in < formal/contracts/smt/*.smt2` | PASS | 21/21 checks as expected | 22.1 |
| sby_awic_weight_auth_prove | `sby -f formal/awic_weight_auth.sby prove` | PASS | PASS (9 s) | 9.5 |
| sby_awic_weight_auth_cover | `sby -f formal/awic_weight_auth.sby cover` | PASS | PASS (10 s) | 10.4 |
| sby_awic_batch_gate_prove | `sby -f formal/awic_batch_gate.sby prove` | PASS | PASS (13 s) | 12.6 |
| sby_awic_batch_gate_cover | `sby -f formal/awic_batch_gate.sby cover` | PASS | PASS (21 s) | 21.4 |
| sby_awic_core_prove | `sby -f formal/awic_core.sby prove` | PASS | PASS (16 s) | 16.0 |
| sby_awic_core_cover | `sby -f formal/awic_core.sby cover` | PASS | PASS (96 s) | 95.5 |
| sby_awic_top_prove | `sby -f formal/awic_top.sby prove` | PASS | PASS (23 s) | 22.9 |
| sby_flexheg_zeroize_fsm_prove | `sby -f formal/flexheg_zeroize_fsm.sby prove` | PASS | PASS (9 s) | 8.8 |
| sby_flexheg_zeroize_fsm_cover | `sby -f formal/flexheg_zeroize_fsm.sby cover` | PASS | PASS (8 s) | 8.4 |
| sby_monotonic_counter_prove | `sby -f formal/monotonic_counter.sby prove` | PASS | PASS (11 s) | 11.4 |
| sby_monotonic_counter_cover | `sby -f formal/monotonic_counter.sby cover` | PASS | PASS (8 s) | 8.1 |
| sby_pod_rate_limiter_prove | `sby -f formal/pod_rate_limiter.sby prove` | PASS | PASS (220 s) | 220.0 |
| sby_pod_rate_limiter_cover | `sby -f formal/pod_rate_limiter.sby cover` | PASS | PASS (18 s) | 18.0 |
| sby_cycle_lease_core_prove | `sby -f formal/cycle_lease_core.sby prove` | PASS | PASS (127 s) | 126.7 |
| sby_cycle_lease_core_cover | `sby -f formal/cycle_lease_core.sby cover` | PASS | PASS (30 s) | 29.8 |
| sby_cycle_auth_gate_prove | `sby -f formal/cycle_auth_gate.sby prove` | PASS | PASS (18 s) | 18.0 |
| sby_cycle_auth_gate_cover | `sby -f formal/cycle_auth_gate.sby cover` | PASS | PASS (14 s) | 14.4 |
| sby_acg1_receiver_prove | `sby -f formal/acg1_receiver.sby prove` | PASS | PASS (17 s) | 17.3 |
| sby_acg1_receiver_cover | `sby -f formal/acg1_receiver.sby cover` | PASS | PASS (23 s) | 22.6 |
| sby_vcad_meter_prove | `sby -f formal/vcad_meter.sby prove` | PASS | PASS (363 s) | 363.1 |
| sby_vcad_meter_cover | `sby -f formal/vcad_meter.sby cover` | PASS | PASS (10 s) | 10.4 |
| sby_link_latency_floor_prove | `sby -f formal/link_latency_floor.sby prove` | PASS | PASS (19 s) | 19.0 |
| sby_link_latency_floor_cover | `sby -f formal/link_latency_floor.sby cover` | PASS | PASS (13 s) | 12.6 |
| sby_op_limits_gate_prove | `sby -f formal/op_limits_gate.sby prove` | PASS | PASS (19 s) | 19.3 |
| sby_op_limits_gate_prove_rate | `sby -f formal/op_limits_gate.sby prove_rate` | PASS | PASS (745 s) | 744.8 |
| sby_op_limits_gate_cover | `sby -f formal/op_limits_gate.sby cover` | PASS | PASS (16 s) | 16.3 |
| sby_guaranteeable_mem_ctrl_prove | `sby -f formal/guaranteeable_mem_ctrl.sby prove` | PASS | PASS (32 s) | 31.7 |
| sby_guaranteeable_mem_ctrl_cover | `sby -f formal/guaranteeable_mem_ctrl.sby cover` | PASS | PASS (25 s) | 25.0 |
| sby_conf_net_logger_prove | `sby -f formal/conf_net_logger.sby prove` | PASS | PASS (10 s) | 9.7 |
| sby_conf_net_logger_cover | `sby -f formal/conf_net_logger.sby cover` | PASS | PASS (21 s) | 21.0 |
| sby_act_tile_prove | `sby -f formal/act_tile.sby prove` | PASS | PASS (311 s) | 311.2 |
| sby_act_tile_cover | `sby -f formal/act_tile.sby cover` | PASS | PASS (27 s) | 26.5 |
| sby_gov_compose_prove | `sby -f formal/gov_compose.sby prove` | PASS | PASS (89 s) | 88.8 |
| sby_gov_compose_cover | `sby -f formal/gov_compose.sby cover` | PASS | PASS (142 s) | 142.2 |
| adversarial_1_34 | `map items 1-34 onto JUnit + SBY results` | PASS | 26/26 items covered by passing tests/proofs | 0.0 |
