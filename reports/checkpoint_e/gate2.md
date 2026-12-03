# Gate 2 results

Generated 2026-11-26T04:56:23+00:00 by `python tools/verify.py --gate 2`. Status values come from the
tools' own output; full logs are in `reports/logs/`, parsed counts in `reports/gate2.json`.

| Check | Command | Status | Observed | Seconds |
|---|---|---|---|---|
| pytest | `python -m pytest -q --junitxml reports/pytest-junit.xml` | PASS | 539 passed, 0 failed, 0 errors, 0 skipped | 2402.8 |
| cargo_test | `cargo test --release` | PASS | 33 passed, 0 failed | 27.6 |
| native_tb_core | `build/netgw/test_tb_core.exe` | PASS | 29 passed, 0 failed | 11.8 |
| lean_contracts | `lake build + #print axioms (formal/contracts)` | PASS | 20 root theorems, standard axioms only | 141.2 |
| smt_contracts | `z3 -smt2 -in < formal/contracts/smt/*.smt2` | PASS | 21/21 checks as expected | 37.2 |
| sby_awic_weight_auth_prove | `sby -f formal/awic_weight_auth.sby prove` | PASS | PASS (18 s) | 18.0 |
| sby_awic_weight_auth_cover | `sby -f formal/awic_weight_auth.sby cover` | PASS | PASS (22 s) | 21.8 |
| sby_awic_batch_gate_prove | `sby -f formal/awic_batch_gate.sby prove` | PASS | PASS (22 s) | 21.5 |
| sby_awic_batch_gate_cover | `sby -f formal/awic_batch_gate.sby cover` | PASS | PASS (27 s) | 27.0 |
| sby_awic_core_prove | `sby -f formal/awic_core.sby prove` | PASS | PASS (33 s) | 32.7 |
| sby_awic_core_cover | `sby -f formal/awic_core.sby cover` | PASS | PASS (134 s) | 133.6 |
| sby_awic_top_prove | `sby -f formal/awic_top.sby prove` | PASS | PASS (50 s) | 49.8 |
| sby_flexheg_zeroize_fsm_prove | `sby -f formal/flexheg_zeroize_fsm.sby prove` | PASS | PASS (13 s) | 12.9 |
| sby_flexheg_zeroize_fsm_cover | `sby -f formal/flexheg_zeroize_fsm.sby cover` | PASS | PASS (15 s) | 14.5 |
| sby_monotonic_counter_prove | `sby -f formal/monotonic_counter.sby prove` | PASS | PASS (38 s) | 37.7 |
| sby_monotonic_counter_cover | `sby -f formal/monotonic_counter.sby cover` | PASS | PASS (30 s) | 30.4 |
| sby_pod_rate_limiter_prove | `sby -f formal/pod_rate_limiter.sby prove` | PASS | PASS (318 s) | 317.8 |
| sby_pod_rate_limiter_cover | `sby -f formal/pod_rate_limiter.sby cover` | PASS | PASS (9 s) | 9.3 |
| sby_cycle_lease_core_prove | `sby -f formal/cycle_lease_core.sby prove` | PASS | PASS (145 s) | 145.3 |
| sby_cycle_lease_core_cover | `sby -f formal/cycle_lease_core.sby cover` | PASS | PASS (18 s) | 17.6 |
| sby_cycle_auth_gate_prove | `sby -f formal/cycle_auth_gate.sby prove` | PASS | PASS (17 s) | 16.8 |
| sby_cycle_auth_gate_cover | `sby -f formal/cycle_auth_gate.sby cover` | PASS | PASS (10 s) | 9.6 |
| sby_acg1_receiver_prove | `sby -f formal/acg1_receiver.sby prove` | PASS | PASS (8 s) | 7.5 |
| sby_acg1_receiver_cover | `sby -f formal/acg1_receiver.sby cover` | PASS | PASS (8 s) | 7.9 |
| sby_vcad_meter_prove | `sby -f formal/vcad_meter.sby prove` | PASS | PASS (314 s) | 314.2 |
| sby_vcad_meter_cover | `sby -f formal/vcad_meter.sby cover` | PASS | PASS (9 s) | 8.6 |
| sby_link_latency_floor_prove | `sby -f formal/link_latency_floor.sby prove` | PASS | PASS (13 s) | 12.7 |
| sby_link_latency_floor_cover | `sby -f formal/link_latency_floor.sby cover` | PASS | PASS (12 s) | 12.3 |
| sby_op_limits_gate_prove | `sby -f formal/op_limits_gate.sby prove` | PASS | PASS (15 s) | 15.3 |
| sby_op_limits_gate_prove_rate | `sby -f formal/op_limits_gate.sby prove_rate` | PASS | PASS (956 s) | 955.9 |
| sby_op_limits_gate_cover | `sby -f formal/op_limits_gate.sby cover` | PASS | PASS (52 s) | 51.7 |
| sby_guaranteeable_mem_ctrl_prove | `sby -f formal/guaranteeable_mem_ctrl.sby prove` | PASS | PASS (93 s) | 92.9 |
| sby_guaranteeable_mem_ctrl_cover | `sby -f formal/guaranteeable_mem_ctrl.sby cover` | PASS | PASS (32 s) | 32.1 |
| sby_conf_net_logger_prove | `sby -f formal/conf_net_logger.sby prove` | PASS | PASS (17 s) | 17.1 |
| sby_conf_net_logger_cover | `sby -f formal/conf_net_logger.sby cover` | PASS | PASS (19 s) | 19.5 |
| sby_gov_compose_prove | `sby -f formal/gov_compose.sby prove` | PASS | PASS (55 s) | 55.5 |
| sby_gov_compose_cover | `sby -f formal/gov_compose.sby cover` | PASS | PASS (90 s) | 89.5 |
| adversarial_1_34 | `map items 1-34 onto JUnit + SBY results` | PASS | 25/25 items covered by passing tests/proofs | 0.0 |
