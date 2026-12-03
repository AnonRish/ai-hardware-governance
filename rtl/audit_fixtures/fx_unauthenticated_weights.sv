// SPDX-License-Identifier: Apache-2.0
// AUDIT FIXTURE (deliberately insecure) — weight RAM writable at any time, no authentication gate.
// Whoever drives the write port can load arbitrary "weights" (e.g. an identity projection) and turn
// the fixed-weight projections into a general matrix multiplier: rule R4 (weights not authenticated).
// The auditor MUST flag this design.
module fx_unauthenticated_weights (
    input  logic       clk,
    input  logic       w_we,
    input  logic [3:0] w_addr,
    input  logic [7:0] w_data,
    input  logic [3:0] r_addr,
    input  logic [7:0] x_in,
    output logic [3:0] token_out
);
  (* hwgov_class = "weight_mem" *) logic [7:0] wmem [16];
  (* hwgov_class = "activation" *) logic [15:0] y_q;
  (* hwgov_class = "token_out" *)  logic [3:0]  tok_q;
  logic [7:0] w_rd;

  always_ff @(posedge clk) begin
    if (w_we) wmem[w_addr] <= w_data;
    w_rd  <= wmem[r_addr];
    y_q   <= $unsigned($signed({{8{w_rd[7]}}, w_rd}) * $signed({{8{x_in[7]}}, x_in}));
    tok_q <= y_q[15:12] ^ y_q[11:8] ^ y_q[7:4] ^ y_q[3:0];  // toy output stage: XOR fold of the activation
  end

  assign token_out = tok_q;
endmodule
