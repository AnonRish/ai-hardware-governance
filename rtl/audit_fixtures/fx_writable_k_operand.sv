// SPDX-License-Identifier: Apache-2.0
// AUDIT FIXTURE (deliberately insecure) — K operand writable from a host CSR port.
// A memory-mapped CSR write lets software set the K operand of q.K^T to arbitrary values: a direct
// operand-injection (GEMM-laundering) channel, rule R2. The auditor MUST flag this design.
module fx_writable_k_operand (
    input  logic            clk,
    input  logic            rst_n,
    input  logic            csr_we,
    input  logic [1:0]      csr_addr,
    input  logic [7:0]      csr_wdata,
    input  logic            start,
    input  logic [3:0][7:0] q_in,
    output logic [3:0]      token_out
);
  (* hwgov_class = "dyn_operand" *) logic [3:0][7:0] k_q;
  (* hwgov_class = "dyn_result" *)  logic [31:0]     s_q;
  (* hwgov_class = "token_out" *)   logic [3:0]      tok_q;

  logic [31:0] s;
  always_comb begin
    s = '0;
    for (int unsigned i = 0; i < 4; i++) begin
      s = s + $unsigned($signed({{24{q_in[i][7]}}, q_in[i]}) * $signed({{24{k_q[i][7]}}, k_q[i]}));
    end
  end

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      k_q   <= '0;
      s_q   <= '0;
      tok_q <= '0;
    end else begin
      if (csr_we) k_q[csr_addr] <= csr_wdata;
      if (start) s_q <= s;
      tok_q <= s_q[3:0];  // token emitted the cycle after the score is registered
    end
  end

  assign token_out = tok_q;
endmodule
