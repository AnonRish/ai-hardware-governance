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

  // Sign-extend a byte. A cast rather than {{24{v[7]}}, v}: Icarus reports a bit select inside a function
  // called from always_comb as unsupported for sensitivity analysis.
  function automatic logic [31:0] sx32(input logic [7:0] v);
    sx32 = $unsigned(32'($signed(v)));
  endfunction

  logic [31:0] s;
  always_comb begin
    s = '0;
    for (int unsigned i = 0; i < 4; i++) begin
      s = s + $unsigned($signed(sx32(q_in[i])) * $signed(sx32(k_q[i])));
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
      // Toy output stage: the token (XOR fold of the score) is emitted the cycle after the score is registered.
      tok_q <= s_q[31:28] ^ s_q[27:24] ^ s_q[23:20] ^ s_q[19:16] ^ s_q[15:12] ^ s_q[11:8] ^ s_q[7:4] ^ s_q[3:0];
    end
  end

  assign token_out = tok_q;
endmodule
