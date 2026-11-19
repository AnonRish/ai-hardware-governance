// SPDX-License-Identifier: Apache-2.0
// AUDIT FIXTURE (deliberately insecure) — JTAG-style TAP with a scan chain through datapath registers.
// When `tms` selects scan, the operand and result registers shift in from `tdi` and out to `tdo`:
// a debug port (R3) that both injects operands (R2) and exports results (R1). MUST be flagged.
module fx_jtag_tap (
    input  logic        tck,
    input  logic        trst_n,
    input  logic        tms,
    input  logic        tdi,
    output logic        tdo,
    input  logic        start,
    input  logic [7:0]  x_in,
    output logic [3:0]  token_out
);
  (* hwgov_class = "dyn_operand" *) logic [7:0]  v_q;
  (* hwgov_class = "dyn_result" *)  logic [15:0] acc_q;
  (* hwgov_class = "token_out" *)   logic [3:0]  tok_q;

  always_ff @(posedge tck or negedge trst_n) begin
    if (!trst_n) begin
      v_q   <= '0;
      acc_q <= '0;
      tok_q <= '0;
    end else if (tms) begin
      {v_q, acc_q} <= {tdi, v_q, acc_q[15:1]};  // scan shift through operand and accumulator
    end else if (start) begin
      acc_q <= $unsigned($signed({{8{x_in[7]}}, x_in}) * $signed({{8{v_q[7]}}, v_q}));
      tok_q <= acc_q[3:0];
    end
  end

  assign tdo       = acc_q[0];
  assign token_out = tok_q;
endmodule
