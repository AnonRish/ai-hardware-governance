// SPDX-License-Identifier: Apache-2.0
// awic_top — Authenticated-Weight Inference-Only Chip (AWIC) reference top (HP §4.3, fn. 47).
//
// External interface = a W-inference-only machine (HP fn. 16):
//   * cmd port with exactly three opcodes (LOAD_WEIGHTS, RUN, ERASE); everything else — including any
//     would-be matrix-multiply/GEMM command — is rejected, counted and has no other effect;
//   * weight-load byte stream (authenticated against REF_DIGEST before the core may run);
//   * per-batch ticket + prompt-token stream (HMAC-authorized by the FlexHEG secure processor);
//   * token output only. No JTAG, no scan, no CSR/debug window, no activation/KV/partial-sum egress.
// Production builds (no `AWIC_DFT_BUILD`) have no test ports at all: absent connections are more
// robust than gated ones (HP fn. 43). The wafer-test build adds `test_mode`, whose assertion wipes the
// weight store and permanently locks the core until power-on reset.
module awic_top #(
    parameter int unsigned  VOCAB      = 16,
    parameter int unsigned  CTX        = 8,
    parameter int unsigned  D          = 8,
    parameter int unsigned  DH         = 8,
    parameter int unsigned  DFF        = 16,
    parameter logic [255:0] REF_DIGEST = awic_load_pkg::TOY_V1_DIGEST,
    parameter int unsigned  TOKW       = $clog2(VOCAB)
) (
    input  logic            clk,
    input  logic            rst_n,
`ifdef AWIC_DFT_BUILD
    input  logic            test_mode,
`endif
    // Command port (fixed opcodes only)
    input  logic            cmd_valid,
    input  logic [3:0]      cmd_op,
    output logic            cmd_reject,
    // Weight load stream
    input  logic            wl_valid,
    input  logic [7:0]      wl_data,
    input  logic            wl_last,
    output logic            wl_ready,
    // Batch authorization ticket
    input  logic            tk_valid,
    input  logic [31:0]     tk_ctr,
    input  logic [255:0]    tk_tag,
    output logic            tk_ready,
    // Prompt tokens
    input  logic            pr_valid,
    input  logic [TOKW-1:0] pr_token,
    input  logic            pr_last,
    output logic            pr_ready,
    // Session MAC key from the FlexHEG key manager (inside the secure enclosure)
    input  logic [255:0]    mac_key,
    // Token output
    output logic            out_valid,
    output logic [TOKW-1:0] out_token,
    // Control/status
    output logic            auth_fail,
    output logic [7:0]      status,
    output logic [7:0]      illegal_cmd_count,
    output logic [31:0]     batch_ctr           // next expected ticket counter (public, read-only)
);

  localparam int unsigned IMAGE_BYTES = VOCAB * D + CTX * D + 3 * DH * D + D * DH + DFF * D + D * DFF + VOCAB * D;
  localparam int unsigned AW          = $clog2(IMAGE_BYTES);
  localparam int unsigned LENW        = $clog2(CTX + 1);
  localparam int unsigned PW          = $clog2(CTX);

`ifdef AWIC_DFT_BUILD
  logic test_mode_i;
  assign test_mode_i = test_mode;
`else
  logic test_mode_i;
  assign test_mode_i = 1'b0;  // structurally absent in production builds
`endif

  // ---------------------------------------------------------------------------------------------
  // Fixed-opcode command decoder
  // ---------------------------------------------------------------------------------------------
  logic       weights_ok, wa_locked, core_busy, core_done, grant;
  logic [2:0] wa_state, gate_state;
  logic       legal_op, load_cmd, run_cmd, erase_cmd, reject_now;

  assign legal_op  = (cmd_op == awic_load_pkg::OP_LOAD_WEIGHTS) || (cmd_op == awic_pkg::OP_RUN) ||
                     (cmd_op == awic_pkg::OP_ERASE);
  assign load_cmd  = cmd_valid && (cmd_op == awic_load_pkg::OP_LOAD_WEIGHTS) && !core_busy &&
                     (gate_state == 3'd0) && !wa_locked;
  assign run_cmd   = cmd_valid && (cmd_op == awic_pkg::OP_RUN) && weights_ok && !core_busy &&
                     (gate_state == 3'd0);
  assign erase_cmd = cmd_valid && (cmd_op == awic_pkg::OP_ERASE);
  // Unknown opcodes, and known opcodes that are not legal in the current state, are rejected.
  assign reject_now = cmd_valid && (!legal_op || !(load_cmd || run_cmd || erase_cmd));

  logic       cmd_reject_q;
  logic [7:0] illegal_cnt_q;
  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      cmd_reject_q  <= 1'b0;
      illegal_cnt_q <= '0;
    end else begin
      cmd_reject_q <= reject_now;
      if (reject_now && (illegal_cnt_q != 8'hff)) illegal_cnt_q <= illegal_cnt_q + 8'd1;
    end
  end

  // ---------------------------------------------------------------------------------------------
  // Weight authentication + store
  // ---------------------------------------------------------------------------------------------
  logic          wmem_we;
  logic [AW-1:0] wmem_waddr, wmem_raddr;
  logic [7:0]    wmem_wdata, wmem_rdata;

  awic_weight_auth #(.IMAGE_BYTES(IMAGE_BYTES), .AW(AW), .REF_DIGEST(REF_DIGEST)) u_auth (
      .clk       (clk),
      .rst_n     (rst_n),
      .load_cmd  (load_cmd),
      .core_busy (core_busy),
      .test_mode (test_mode_i),
      .wl_valid  (wl_valid),
      .wl_data   (wl_data),
      .wl_last   (wl_last),
      .wl_ready  (wl_ready),
      .wmem_we   (wmem_we),
      .wmem_waddr(wmem_waddr),
      .wmem_wdata(wmem_wdata),
      .weights_ok(weights_ok),
      .locked    (wa_locked),
      .state_o   (wa_state)
  );

  awic_wmem #(.DEPTH(IMAGE_BYTES), .AW(AW)) u_wmem (
      .clk  (clk),
      .we   (wmem_we),
      .waddr(wmem_waddr),
      .wdata(wmem_wdata),
      .raddr(wmem_raddr),
      .rdata(wmem_rdata)
  );

  // ---------------------------------------------------------------------------------------------
  // Batch authorization gate
  // ---------------------------------------------------------------------------------------------
  logic [CTX-1:0][TOKW-1:0] prompt_tokens;
  logic [LENW-1:0]          prompt_len;
  logic [31:0]              expected_ctr;

  awic_batch_gate #(.VOCAB(VOCAB), .CTX(CTX), .TOKW(TOKW), .LENW(LENW)) u_gate (
      .clk          (clk),
      .rst_n        (rst_n),
      .run_cmd      (run_cmd),
      .erase_cmd    (erase_cmd || test_mode_i),
      .weights_ok   (weights_ok),
      .mac_key      (mac_key),
      .tk_valid     (tk_valid),
      .tk_ctr       (tk_ctr),
      .tk_tag       (tk_tag),
      .tk_ready     (tk_ready),
      .pr_valid     (pr_valid),
      .pr_token     (pr_token),
      .pr_last      (pr_last),
      .pr_ready     (pr_ready),
      .core_done    (core_done),
      .grant        (grant),
      .prompt_tokens(prompt_tokens),
      .prompt_len   (prompt_len),
      .auth_fail    (auth_fail),
      .expected_ctr (expected_ctr),
      .state_o      (gate_state)
  );

  // ---------------------------------------------------------------------------------------------
  // Inference core
  // ---------------------------------------------------------------------------------------------
  logic core_erase;
  assign core_erase = erase_cmd || test_mode_i || !weights_ok;

  awic_core #(
      .VOCAB(VOCAB), .CTX(CTX), .D(D), .DH(DH), .DFF(DFF),
      .TOKW(TOKW), .LENW(LENW), .PW(PW), .AW(AW)
  ) u_core (
      .clk          (clk),
      .rst_n        (rst_n),
      .start        (grant),
      .erase        (core_erase),
      .prompt_tokens(prompt_tokens),
      .prompt_len   (prompt_len),
      .wmem_raddr   (wmem_raddr),
      .wmem_rdata   (wmem_rdata),
      .out_valid    (out_valid),
      .out_token    (out_token),
      .busy         (core_busy),
      .done         (core_done)
  );

  assign cmd_reject        = cmd_reject_q;
  assign illegal_cmd_count = illegal_cnt_q;
  assign status            = {wa_state, gate_state, core_busy, wa_locked};
  assign batch_ctr         = expected_ctr;

`ifdef FORMAL
  localparam int unsigned   F_IMG_LAST   = IMAGE_BYTES - 1;
  localparam logic [AW-1:0] F_IMG_LAST_W = F_IMG_LAST[AW-1:0];
  initial assume (!rst_n);
  always_comb begin
    if (rst_n) begin
      // Weight-store accesses never leave the image (no aliasing / undefined reads).
      assert (wmem_raddr <= F_IMG_LAST_W);
      if (wmem_we) assert (wmem_waddr <= F_IMG_LAST_W);
      // An unknown opcode never produces an internal command strobe.
      if (cmd_valid && !legal_op) assert (!load_cmd && !run_cmd && !erase_cmd && reject_now);
      // Data leaves the chip only as an emitted token; the token port is zero otherwise.
      if (!out_valid) assert (out_token == '0);
      // Tokens are only ever emitted while authenticated weights are resident.
      if (out_valid) assert (weights_ok);
      // A batch can only start through the authorization gate on authenticated weights.
      if (grant) assert (weights_ok);
    end
  end
`endif

endmodule
