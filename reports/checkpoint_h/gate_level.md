# Gate-level overhead of the governance logic [VERIFIED_IN_TOOL]

Generic two-input CMOS netlists (`synth -flatten; abc -g cmos2`); transistors are Yosys' `stat -tech cmos` estimate, logic depth the longest register-to-register / port path in gate levels (the critical path in unit gate delays). No PDK on this host: absolute area and timing are `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]`.

| block | role | cells | gates | flip-flops | transistors | logic depth |
|---|---|---|---|---|---|---|
| `cycle_auth_gate` | governance | 36,243 | 31,531 | 4,712 | 111,910 | 147 |
| `vcad_hw_telemetry` | governance | 36,761 | 31,500 | 5,261 | 114,078 | 104 |
| `act_tile` | baseline compute tile | 17,573 | 15,922 | 1,651 | 60,192 | 68 |
| `verif_native_tile` | baseline compute tile | 22,374 | 21,465 | 909 | 79,486 | 718 |

Governance total: 73,004 cells, 225,988 transistors, 9,973 flip-flops.

* against `act_tile`: 415.4 % of its cells, 375.4 % of its transistors, 604.1 % of its flip-flops
* against `verif_native_tile`: 326.3 % of its cells, 284.3 % of its transistors, 1097.1 % of its flip-flops

## RTL vs netlist equivalence [GATE_LEVEL_EQUIVALENT]

Compositional, both halves proven: (1) each block around its arithmetic leaves, kept as modules, the same leaf netlists on both sides and cut out (their outputs shared inputs, their inputs compared outputs), (2) each leaf netlist, as synthesized inside the block, against the leaf's RTL. The base case (agreement from reset) is checked by co-simulation in tests/ext_h_gatelevel.

| block | paired nets ($equiv) | proven | unproven | shared leaves | seconds |
|---|---|---|---|---|---|
| `cycle_auth_gate` | 11,089 | 11,089 | 0 | sha256_core | 3008 |
| `vcad_hw_telemetry` | 11,447 | 11,447 | 0 | sha256_core | 3505 |
| `verif_native_tile` | 2,294 | 2,294 | 0 | fp32_add, fp32_from_int | 1904 |

| leaf (in block) | paired nets ($equiv) | proven | unproven | seconds |
|---|---|---|---|---|
| `sha256_core` (in `cycle_auth_gate`) | 2,638 | 2,638 | 0 | 2661 |
| `sha256_core` (in `vcad_hw_telemetry`) | 2,638 | 2,638 | 0 | 2671 |
| `fp32_add` (in `verif_native_tile`) | 408 | 408 | 0 | 62 |
| `fp32_from_int` (in `verif_native_tile`) | 34 | 34 | 0 | 13 |

## Planted netlist edits (checklist item #27): each must be rejected

| edit of `cycle_auth_gate` | checked by | verdict | unproven pairs | seconds |
|---|---|---|---|---|
| `tamper_path_gate` | against the signed-off netlist | rejected | 3 (tamper_fuse_burn, u_core.tamper_fuse_burn, u_core.tamper_q) | 2505 |
| `trigger_trojan` | against the signed-off netlist | rejected | 1 (tamper_fused) | 899 |
| `sha256_round_gate` | leaf proof | rejected | 7 (a_n, e_n, h_fin) | 370 |
