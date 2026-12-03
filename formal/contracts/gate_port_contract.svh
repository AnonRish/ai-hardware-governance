// SPDX-License-Identifier: Apache-2.0
// Port contract of cycle_auth_gate (specs/gov_contracts.json GATE.Ga / GATE.Gb / GATE.Gd; ARCHITECTURE.md §17.4).
//
// One text, two uses (assume-guarantee):
//   * formal/cycle_lease_core.sby ASSERTS every clause of the real lease core, under the gate's environment
//     assumptions GATE.A1 / GATE.A2 only, for every input behaviour (every message, format and MAC verdict the
//     ACG1 receiver could present, every key / floor / workload / suspend / tamper input);
//   * formal/gov_compose.sby replaces cycle_auth_gate by formal/stubs/stub_cycle_auth_gate.sv, whose outputs are
//     free in every cycle and constrained by nothing but ASSUMING these same clauses (GATE_CONTRACT_ASSUME).
// cycle_auth_gate drives each port named here straight from the same-named port of u_core (checked on the
// elaborated netlist: tests/ext_e_compose/test_structural_isolation.py), so every behaviour of the real gate is a
// behaviour of the abstraction, and a property proved of the composition with the abstraction holds of the
// composition with the real gate. The system environment of the composed proof assumes GATE.A1 / GATE.A2 itself.
//
// Signals used from the including module: clk, rst_n, aon_rst_n, fuse_sense, tamper_trip, wl_class, state_o,
// remaining_cycles, capabilities_quota_cycles, compute_en, exec_en, cap_compute_en, tamper_fused, lease_accept.
// Gate state encoding (cycle_lease_core gate_state_t): 0 BOOT, 3 AUTH. Capabilities classes (PAI Supplement C,
// cycle_auth_pkg): 5 CAPABILITIES_RND, 6 UNKNOWN_OR_AMBIGUOUS, 7 RESERVED_7 (the same three as is_cap_class).
// Every clause is a combinational check over the current ports and one-cycle-old samples (gc_*), so it means the
// same thing as an assertion and as an assumption, and never relies on $past under the async-reset model.
`ifdef GATE_CONTRACT_ASSUME
  `define GATE_CLAUSE(e) assume (e)
`else
  `define GATE_CLAUSE(e) assert (e)
`endif

  logic        gc_valid = 1'b0, gc_rst = 1'b0, gc_aon = 1'b0, gc_auth = 1'b0, gc_accept = 1'b0, gc_ce = 1'b0;
  logic        gc_capx = 1'b0, gc_fused = 1'b0, gc_trip = 1'b0;
  logic [63:0] gc_rem = '0, gc_quota = '0;
  logic        gc_cap_class;
  assign gc_cap_class = (wl_class == 3'd5) || (wl_class == 3'd6) || (wl_class == 3'd7);
  always_ff @(posedge clk) begin
    gc_valid  <= 1'b1;
    gc_rst    <= rst_n;
    gc_aon    <= aon_rst_n;
    gc_auth   <= (state_o == 3'd3);
    gc_accept <= lease_accept;
    gc_ce     <= compute_en;
    gc_capx   <= exec_en && gc_cap_class;
    gc_fused  <= tamper_fused;
    gc_trip   <= tamper_trip;
    gc_rem    <= remaining_cycles;
    gc_quota  <= capabilities_quota_cycles;
  end

  always_comb begin
    // GATE.Ga: authorization exists only in AUTH, is entered only through an accepted lease (a functional reset
    // returns to BOOT with empty counters), and the remaining cycles and the capabilities quota count down by
    // exactly the enabled cycles and the capabilities-class execution cycles.
    if (!rst_n) `GATE_CLAUSE((state_o == 3'd0) && (remaining_cycles == 64'd0) && (capabilities_quota_cycles == 64'd0));
    if (gc_valid && !gc_rst) `GATE_CLAUSE(state_o == 3'd0);
    if (state_o != 3'd3) `GATE_CLAUSE(remaining_cycles == 64'd0);
    if (compute_en) `GATE_CLAUSE((state_o == 3'd3) && (remaining_cycles != 64'd0) && !tamper_fused && !tamper_trip);
    if (gc_valid && gc_rst && (state_o == 3'd3) && !gc_auth) `GATE_CLAUSE(gc_accept);
    if (gc_valid && gc_rst && rst_n && gc_accept) `GATE_CLAUSE((state_o == 3'd3) && (remaining_cycles != 64'd0));
    if (gc_valid && gc_rst && gc_auth && !gc_accept && (state_o == 3'd3)) begin
      `GATE_CLAUSE(remaining_cycles == gc_rem - (gc_ce ? 64'd1 : 64'd0));
      `GATE_CLAUSE(capabilities_quota_cycles == gc_quota - (gc_capx ? 64'd1 : 64'd0));
    end
    // GATE.Gd: every enable is a compute_en cycle; capabilities-class execution needs a non-zero quota.
    if (exec_en) `GATE_CLAUSE(compute_en);
    if (cap_compute_en) `GATE_CLAUSE(compute_en && (capabilities_quota_cycles != 64'd0));
    if (exec_en && gc_cap_class) `GATE_CLAUSE(capabilities_quota_cycles != 64'd0);
    // GATE.Gb: tamper_fused blocks every enable and every renewal, never falls (also across functional resets),
    // is the sensed fuse while the always-on domain is in reset, and follows a tamper trip in the next cycle.
    if (tamper_fused) `GATE_CLAUSE(!compute_en && !exec_en && !cap_compute_en && !lease_accept);
    if (!aon_rst_n) `GATE_CLAUSE(tamper_fused == fuse_sense);
    if (gc_valid && gc_fused) `GATE_CLAUSE(tamper_fused);
    if (gc_valid && gc_aon && gc_trip) `GATE_CLAUSE(tamper_fused);
  end

`undef GATE_CLAUSE
