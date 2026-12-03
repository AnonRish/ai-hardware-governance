// SPDX-License-Identifier: Apache-2.0
// AUDIT FIXTURE (deliberately insecure) — attention scores readable through a debug register window.
// The internal score registers are muxed onto `dbg_rdata` by a host-controlled `dbg_addr`: a direct
// export of dynamic-matmul results (R1) through a debug port (R3). The auditor MUST flag this design.
module fx_debug_score_readout (
    input  logic            clk,
    input  logic            rst_n,
    input  logic            start,
    input  logic [3:0][7:0] w_q_const,
    input  logic [3:0][7:0] x_in,
    input  logic [1:0]      dbg_addr,
    output logic [31:0]     dbg_rdata,
    output logic [1:0]      token_out
);
  (* hwgov_class = "dyn_result" *) logic [3:0][31:0] score_q;
  (* hwgov_class = "token_out" *)  logic [1:0]       tok_q;

  // Sign-extend a byte. A cast rather than {{24{v[7]}}, v}: Icarus reports a bit select inside a function
  // called from always_comb as unsupported for sensitivity analysis.
  function automatic logic [31:0] sx32(input logic [7:0] v);
    sx32 = $unsigned(32'($signed(v)));
  endfunction

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      score_q <= '0;
      tok_q   <= '0;
    end else if (start) begin
      for (int unsigned i = 0; i < 4; i++) begin
        score_q[i] <= $unsigned($signed(sx32(x_in[i])) * $signed(sx32(w_q_const[i])));
      end
      tok_q <= x_in[0][1:0];
    end
  end

  assign dbg_rdata = score_q[dbg_addr];
  assign token_out = tok_q;
endmodule
