# Gate-level overhead of the governance logic [VERIFIED_IN_TOOL]

Generic two-input CMOS netlists (`synth -flatten; abc -g cmos2`); transistors are Yosys' `stat -tech cmos` estimate, logic depth the longest register-to-register / port path in gate levels (the critical path in unit gate delays). No PDK on this host: absolute area and timing are `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]`.

Scope: every governance block of the repository against both baseline tiles. Every netlist comes from the recipe of the equivalence proofs (arithmetic leaves synthesized as kept modules, then flattened); an area-driven flow without those constraints may shrink them. Only the blocks marked proven are the very netlists the proofs sign off; the others are synthesized the same way but not equivalence-checked. `verif_native_tile` contains one `guaranteeable_mem_ctrl` (its local memory), so that baseline already includes governance logic.

| block | role | equivalence | cells | gates | flip-flops | transistors | logic depth |
|---|---|---|---|---|---|---|---|
| `cycle_auth_gate` | governance | proven | 36,280 | 31,567 | 4,713 | 112,084 | 149 |
| `vcad_hw_telemetry` | governance | proven | 36,761 | 31,500 | 5,261 | 114,078 | 104 |
| `guaranteeable_mem_ctrl` | governance | - | 12,465 | 9,981 | 2,484 | 38,484 | 42 |
| `conf_net_logger` | governance | - | 23,740 | 20,667 | 3,073 | 73,574 | 104 |
| `act_telemetry` | governance | - | 28,920 | 24,880 | 4,040 | 88,984 | 104 |
| `act_tile` | baseline compute tile | - | 17,573 | 15,922 | 1,651 | 60,192 | 68 |
| `verif_native_tile` | baseline compute tile | proven | 22,387 | 21,478 | 909 | 79,528 | 718 |

Governance total: 138,166 cells, 427,204 transistors, 19,571 flip-flops.

* against `act_tile`: 786.2 % of its cells, 709.7 % of its transistors, 1185.4 % of its flip-flops
* against `verif_native_tile`: 617.2 % of its cells, 537.2 % of its transistors, 2153.0 % of its flip-flops

## RTL vs netlist equivalence [GATE_LEVEL_EQUIVALENT]

Compositional, both halves proven: (1) each block around its arithmetic leaves, kept as modules, the same leaf netlists on both sides and cut out (their outputs shared inputs, their inputs compared outputs), (2) each leaf netlist, as synthesized inside the block, against the leaf's RTL. The resets are free inputs of the inductive step, so reset values are inside the proof; agreement from the first reset is checked by co-simulation in tests/ext_h_gatelevel.

| block | paired nets ($equiv) | proven | unproven | shared leaves | seconds |
|---|---|---|---|---|---|
| `cycle_auth_gate` | 11,089 | 11,089 | 0 | sha256_core | 1407 |
| `vcad_hw_telemetry` | 11,447 | 11,447 | 0 | sha256_core | 1518 |
| `verif_native_tile` | 2,294 | 2,294 | 0 | fp32_add, fp32_from_int | 1114 |

| leaf (in block) | paired nets ($equiv) | proven | unproven | seconds |
|---|---|---|---|---|
| `sha256_core` (in `cycle_auth_gate`) | 2,638 | 2,638 | 0 | 1133 |
| `sha256_core` (in `vcad_hw_telemetry`) | 2,638 | 2,638 | 0 | 1196 |
| `fp32_add` (in `verif_native_tile`) | 408 | 408 | 0 | 43 |
| `fp32_from_int` (in `verif_native_tile`) | 34 | 34 | 0 | 1 |

Structural clock check before every proof (each flip-flop clocked by `clk` on the rising edge, no latch, no unknown cell): 0 offenders in the block and leaf netlists.

## Planted netlist edits (checklist item #27): each must be rejected

Every proof first checks the gate netlist's structure (each flip-flop clocked by `clk` on the rising edge, no latch, no unknown cell): Yosys' SAT model ignores clock pins.

| edit of `cycle_auth_gate` | verdict | caught by | evidence | seconds |
|---|---|---|---|---|
| `tamper_path_gate` | rejected | proof against the signed-off netlist | 2 unproven pairs (u_core.tamper_n_q, u_core.tamper_q) | 1175 |
| `trigger_trojan` | rejected | proof against the signed-off netlist | 1 unproven pairs (tamper_fused) | 730 |
| `sha256_round_gate` | rejected | leaf proof | 7 unproven pairs (a_n, e_n, h_fin) | 105 |
| `tamper_latch_clock` | rejected | structural clock check | cycle_auth_gate._40731_: $_DFFE_PN0P_ clocked by floor_we, not clk | 0 |
