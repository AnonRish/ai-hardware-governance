// SPDX-License-Identifier: Apache-2.0
// AUDIT FIXTURE (deliberately insecure) — HNLPU-like split attention head (HP §4.3, fn. 46).
// One attention head is split across chips: K arrives from an HBM-backed buffer over a link
// (`hbm_k_data`, writable by whoever drives the link), and the partial score sums q.k are sent to the
// peer chip over `link_tx_data`. Both are GEMM-laundering channels: K injection (rule R2) and partial
// dynamic-matmul result export (rule R1). The auditor MUST flag this design.
module fx_split_head_partial_sums (
    input  logic              clk,
    input  logic              rst_n,
    input  logic              start,
    input  logic [3:0][7:0]   x_in,
    input  logic              hbm_k_valid,
    input  logic [3:0][7:0]   hbm_k_data,
    (* hwgov_class = "chip_link" *) output logic [31:0] link_tx_data,
    output logic              link_tx_valid
);
  (* hwgov_class = "dyn_operand" *) logic [3:0][7:0] q_q;
  (* hwgov_class = "dyn_operand" *) logic [3:0][7:0] k_q;
  (* hwgov_class = "dyn_result" *)  logic [31:0]     partial_q;
  logic valid_q;

  // Sign-extend a byte. A cast rather than {{24{v[7]}}, v}: Icarus reports a bit select inside a function
  // called from always_comb as unsupported for sensitivity analysis.
  function automatic logic [31:0] sx32(input logic [7:0] v);
    sx32 = $unsigned(32'($signed(v)));
  endfunction

  logic [31:0] partial;
  always_comb begin
    partial = '0;
    for (int unsigned i = 0; i < 4; i++) begin
      partial = partial + $unsigned($signed(sx32(q_q[i])) * $signed(sx32(k_q[i])));
    end
  end

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      q_q       <= '0;
      k_q       <= '0;
      partial_q <= '0;
      valid_q   <= 1'b0;
    end else begin
      valid_q <= start;
      if (start) q_q <= x_in;  // "projection" elided: q is a direct function of the input here
      if (hbm_k_valid) k_q <= hbm_k_data;
      if (start) partial_q <= partial;
    end
  end

  assign link_tx_data  = partial_q;
  assign link_tx_valid = valid_q;
endmodule
