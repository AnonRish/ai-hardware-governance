# Gate 2 results

Generated 2026-11-27T00:23:41+00:00 by `python tools/verify.py --gate 2`. Status values come from the
tools' own output; full logs are in `reports/logs/`, parsed counts in `reports/gate2.json`.

| Check | Command | Status | Observed | Seconds |
|---|---|---|---|---|
| pytest | `python -m pytest -q --junitxml reports/pytest-junit.xml` | PASS | 604 passed, 0 failed, 0 errors, 0 skipped | 2715.3 |
| cargo_test | `cargo test --release` | PASS | 33 passed, 0 failed | 14.1 |
| gatesim_test | `cargo test --release --offline (tools/gatesim)` | PASS | 5 passed, 0 failed | 11.7 |
| native_tb_core | `build/netgw/test_tb_core.exe` | PASS | 29 passed, 0 failed | 9.6 |
| power_calibration | `hwgov.power.calibrator on the calibration set (reports/power_calibration.md)` | PASS | 100 windows; selected iteration 3; held-out median 0.36 % (max 1.82 %); nameplate 27.0 % | 10.1 |
| lean_contracts | `lake build + #print axioms (formal/contracts)` | PASS | 20 root theorems, standard axioms only | 77.8 |
| smt_contracts | `z3 -smt2 -in < formal/contracts/smt/*.smt2` | PASS | 21/21 checks as expected | 29.3 |
| sby_awic_weight_auth_prove | `sby -f formal/awic_weight_auth.sby prove` | PASS | PASS (18 s) | 17.5 |
| sby_awic_weight_auth_cover | `sby -f formal/awic_weight_auth.sby cover` | PASS | PASS (15 s) | 14.6 |
| sby_awic_batch_gate_prove | `sby -f formal/awic_batch_gate.sby prove` | PASS | PASS (18 s) | 18.4 |
| sby_awic_batch_gate_cover | `sby -f formal/awic_batch_gate.sby cover` | PASS | PASS (30 s) | 30.5 |
| sby_awic_core_prove | `sby -f formal/awic_core.sby prove` | PASS | PASS (30 s) | 29.5 |
| sby_awic_core_cover | `sby -f formal/awic_core.sby cover` | PASS | PASS (185 s) | 185.3 |
| sby_awic_top_prove | `sby -f formal/awic_top.sby prove` | PASS | PASS (56 s) | 56.4 |
| sby_flexheg_zeroize_fsm_prove | `sby -f formal/flexheg_zeroize_fsm.sby prove` | PASS | PASS (19 s) | 19.5 |
| sby_flexheg_zeroize_fsm_cover | `sby -f formal/flexheg_zeroize_fsm.sby cover` | PASS | PASS (17 s) | 16.7 |
| sby_monotonic_counter_prove | `sby -f formal/monotonic_counter.sby prove` | PASS | PASS (21 s) | 21.4 |
| sby_monotonic_counter_cover | `sby -f formal/monotonic_counter.sby cover` | PASS | PASS (15 s) | 14.6 |
| sby_pod_rate_limiter_prove | `sby -f formal/pod_rate_limiter.sby prove` | PASS | PASS (418 s) | 417.5 |
| sby_pod_rate_limiter_cover | `sby -f formal/pod_rate_limiter.sby cover` | PASS | PASS (22 s) | 22.4 |
| sby_cycle_lease_core_prove | `sby -f formal/cycle_lease_core.sby prove` | PASS | PASS (208 s) | 208.3 |
| sby_cycle_lease_core_cover | `sby -f formal/cycle_lease_core.sby cover` | PASS | PASS (34 s) | 34.0 |
| sby_cycle_auth_gate_prove | `sby -f formal/cycle_auth_gate.sby prove` | PASS | PASS (18 s) | 18.0 |
| sby_cycle_auth_gate_cover | `sby -f formal/cycle_auth_gate.sby cover` | PASS | PASS (22 s) | 21.8 |
| sby_acg1_receiver_prove | `sby -f formal/acg1_receiver.sby prove` | PASS | PASS (21 s) | 21.1 |
| sby_acg1_receiver_cover | `sby -f formal/acg1_receiver.sby cover` | PASS | PASS (22 s) | 21.9 |
| sby_vcad_meter_prove | `sby -f formal/vcad_meter.sby prove` | PASS | PASS (606 s) | 605.6 |
| sby_vcad_meter_cover | `sby -f formal/vcad_meter.sby cover` | PASS | PASS (23 s) | 23.3 |
| sby_link_latency_floor_prove | `sby -f formal/link_latency_floor.sby prove` | PASS | PASS (46 s) | 46.4 |
| sby_link_latency_floor_cover | `sby -f formal/link_latency_floor.sby cover` | PASS | PASS (20 s) | 20.2 |
| sby_op_limits_gate_prove | `sby -f formal/op_limits_gate.sby prove` | PASS | PASS (27 s) | 26.6 |
| sby_op_limits_gate_prove_rate | `sby -f formal/op_limits_gate.sby prove_rate` | PASS | PASS (1216 s) | 1215.8 |
| sby_op_limits_gate_cover | `sby -f formal/op_limits_gate.sby cover` | PASS | PASS (31 s) | 31.2 |
| sby_guaranteeable_mem_ctrl_prove | `sby -f formal/guaranteeable_mem_ctrl.sby prove` | PASS | PASS (36 s) | 36.0 |
| sby_guaranteeable_mem_ctrl_cover | `sby -f formal/guaranteeable_mem_ctrl.sby cover` | PASS | PASS (61 s) | 60.6 |
| sby_conf_net_logger_prove | `sby -f formal/conf_net_logger.sby prove` | PASS | PASS (34 s) | 34.5 |
| sby_conf_net_logger_cover | `sby -f formal/conf_net_logger.sby cover` | PASS | PASS (35 s) | 35.3 |
| sby_act_tile_prove | `sby -f formal/act_tile.sby prove` | PASS | PASS (552 s) | 551.6 |
| sby_act_tile_cover | `sby -f formal/act_tile.sby cover` | PASS | PASS (33 s) | 33.0 |
| sby_verif_native_tile_prove | `sby -f formal/verif_native_tile.sby prove` | PASS | PASS (42 s) | 41.7 |
| sby_verif_native_tile_cover | `sby -f formal/verif_native_tile.sby cover` | PASS | PASS (449 s) | 449.5 |
| sby_gov_compose_prove | `sby -f formal/gov_compose.sby prove` | PASS | PASS (99 s) | 99.2 |
| sby_gov_compose_cover | `sby -f formal/gov_compose.sby cover` | PASS | PASS (224 s) | 224.0 |
| adversarial_1_34 | `map items 1-34 onto JUnit + SBY results` | PASS | 29/29 items covered by passing tests/proofs | 0.0 |
