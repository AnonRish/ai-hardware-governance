# Gate 2 results

Generated 2026-11-18T23:40:31+00:00 by `python tools/verify.py --gate 2`. Status values come from the
tools' own output; full logs are in `reports/logs/`, parsed counts in `reports/gate2.json`.

| Check | Command | Status | Observed | Seconds |
|---|---|---|---|---|
| pytest | `python -m pytest -q --junitxml reports/pytest-junit.xml` | PASS | 218 passed, 0 failed, 0 errors, 0 skipped | 110.3 |
| cargo_test | `cargo test --release` | PASS | 17 passed, 0 failed | 5.7 |
| native_tb_core | `build/netgw/test_tb_core.exe` | PASS | 29 passed, 0 failed | 5.0 |
| sby_awic_weight_auth_prove | `sby -f formal/awic_weight_auth.sby prove` | PASS | PASS (7 s) | 6.9 |
| sby_awic_weight_auth_cover | `sby -f formal/awic_weight_auth.sby cover` | PASS | PASS (5 s) | 5.2 |
| sby_awic_batch_gate_prove | `sby -f formal/awic_batch_gate.sby prove` | PASS | PASS (5 s) | 5.4 |
| sby_awic_batch_gate_cover | `sby -f formal/awic_batch_gate.sby cover` | PASS | PASS (11 s) | 11.0 |
| sby_awic_core_prove | `sby -f formal/awic_core.sby prove` | PASS | PASS (14 s) | 14.1 |
| sby_awic_core_cover | `sby -f formal/awic_core.sby cover` | PASS | PASS (75 s) | 75.2 |
| sby_awic_top_prove | `sby -f formal/awic_top.sby prove` | PASS | PASS (8 s) | 8.4 |
| sby_flexheg_zeroize_fsm_prove | `sby -f formal/flexheg_zeroize_fsm.sby prove` | PASS | PASS (5 s) | 5.4 |
| sby_flexheg_zeroize_fsm_cover | `sby -f formal/flexheg_zeroize_fsm.sby cover` | PASS | PASS (5 s) | 4.8 |
| sby_monotonic_counter_prove | `sby -f formal/monotonic_counter.sby prove` | PASS | PASS (7 s) | 7.2 |
| sby_monotonic_counter_cover | `sby -f formal/monotonic_counter.sby cover` | PASS | PASS (4 s) | 4.3 |
| sby_pod_rate_limiter_prove | `sby -f formal/pod_rate_limiter.sby prove` | PASS | PASS (125 s) | 125.0 |
| sby_pod_rate_limiter_cover | `sby -f formal/pod_rate_limiter.sby cover` | PASS | PASS (5 s) | 5.4 |
| adversarial_1_9 | `map items 1-9 onto JUnit + SBY results` | PASS | 9/9 items covered by passing tests/proofs | 0.0 |
