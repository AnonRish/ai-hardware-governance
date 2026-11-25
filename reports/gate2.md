# Gate 2 results

Generated 2026-11-25T19:05:37+00:00 by `python tools/verify.py --gate 2`. Status values come from the
tools' own output; full logs are in `reports/logs/`, parsed counts in `reports/gate2.json`.

| Check | Command | Status | Observed | Seconds |
|---|---|---|---|---|
| pytest | `python -m pytest -q --junitxml reports/pytest-junit.xml` | PASS | 483 passed, 0 failed, 0 errors, 0 skipped | 2046.6 |
| cargo_test | `cargo test --release` | PASS | 33 passed, 0 failed | 21.7 |
| native_tb_core | `build/netgw/test_tb_core.exe` | PASS | 29 passed, 0 failed | 10.4 |
| sby_awic_weight_auth_prove | `sby -f formal/awic_weight_auth.sby prove` | PASS | PASS (22 s) | 22.2 |
| sby_awic_weight_auth_cover | `sby -f formal/awic_weight_auth.sby cover` | PASS | PASS (36 s) | 35.8 |
| sby_awic_batch_gate_prove | `sby -f formal/awic_batch_gate.sby prove` | PASS | PASS (30 s) | 29.9 |
| sby_awic_batch_gate_cover | `sby -f formal/awic_batch_gate.sby cover` | PASS | PASS (60 s) | 60.3 |
| sby_awic_core_prove | `sby -f formal/awic_core.sby prove` | PASS | PASS (50 s) | 49.6 |
| sby_awic_core_cover | `sby -f formal/awic_core.sby cover` | PASS | PASS (177 s) | 176.8 |
| sby_awic_top_prove | `sby -f formal/awic_top.sby prove` | PASS | PASS (43 s) | 43.3 |
| sby_flexheg_zeroize_fsm_prove | `sby -f formal/flexheg_zeroize_fsm.sby prove` | PASS | PASS (19 s) | 18.8 |
| sby_flexheg_zeroize_fsm_cover | `sby -f formal/flexheg_zeroize_fsm.sby cover` | PASS | PASS (15 s) | 14.7 |
| sby_monotonic_counter_prove | `sby -f formal/monotonic_counter.sby prove` | PASS | PASS (21 s) | 20.9 |
| sby_monotonic_counter_cover | `sby -f formal/monotonic_counter.sby cover` | PASS | PASS (17 s) | 17.3 |
| sby_pod_rate_limiter_prove | `sby -f formal/pod_rate_limiter.sby prove` | PASS | PASS (262 s) | 262.2 |
| sby_pod_rate_limiter_cover | `sby -f formal/pod_rate_limiter.sby cover` | PASS | PASS (14 s) | 14.3 |
| sby_cycle_lease_core_prove | `sby -f formal/cycle_lease_core.sby prove` | PASS | PASS (108 s) | 107.9 |
| sby_cycle_lease_core_cover | `sby -f formal/cycle_lease_core.sby cover` | PASS | PASS (18 s) | 17.6 |
| sby_acg1_receiver_prove | `sby -f formal/acg1_receiver.sby prove` | PASS | PASS (17 s) | 16.6 |
| sby_acg1_receiver_cover | `sby -f formal/acg1_receiver.sby cover` | PASS | PASS (15 s) | 15.2 |
| sby_vcad_meter_prove | `sby -f formal/vcad_meter.sby prove` | PASS | PASS (363 s) | 362.9 |
| sby_vcad_meter_cover | `sby -f formal/vcad_meter.sby cover` | PASS | PASS (12 s) | 12.0 |
| sby_link_latency_floor_prove | `sby -f formal/link_latency_floor.sby prove` | PASS | PASS (17 s) | 17.0 |
| sby_link_latency_floor_cover | `sby -f formal/link_latency_floor.sby cover` | PASS | PASS (10 s) | 9.9 |
| sby_op_limits_gate_prove | `sby -f formal/op_limits_gate.sby prove` | PASS | PASS (16 s) | 16.3 |
| sby_op_limits_gate_prove_rate | `sby -f formal/op_limits_gate.sby prove_rate` | PASS | PASS (1186 s) | 1185.6 |
| sby_op_limits_gate_cover | `sby -f formal/op_limits_gate.sby cover` | PASS | PASS (21 s) | 21.4 |
| adversarial_1_24 | `map items 1-24 onto JUnit + SBY results` | PASS | 24/24 items covered by passing tests/proofs | 0.0 |
