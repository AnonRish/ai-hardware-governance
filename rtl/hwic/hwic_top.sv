// SPDX-License-Identifier: Apache-2.0
// hwic_top — Hardwired-Weight Inference-Only Chip (HWIC / MSIC-style, HP §4.3).
//
// Same hardwired inference core and batch-authorization gate as the AWIC, but the weights are the
// generated constant ROM `hwic_weight_rom` (weights fixed "in metal"). There is no weight-load port,
// no hasher and no writable weight storage at all, so LOAD_WEIGHTS is simply an illegal opcode here.
module hwic_top #(
    parameter int unsigned VOCAB = 16,
    parameter int unsigned CTX   = 8,
    parameter int unsigned D     = 8,
    parameter int unsigned DH    = 8,
    parameter int unsigned DFF   = 16,
    parameter int unsigned TOKW  = $clog2(VOCAB)
) (
    input  logic            clk,
    input  logic            rst_n,
    input  logic            cmd_valid,
    input  logic [3:0]      cmd_op,
    output logic            cmd_reject,
    input  logic            tk_valid,
    input  logic [31:0]     tk_ctr,
    input  logic [255:0]    tk_tag,
    output logic            tk_ready,
    input  logic            pr_valid,
    input  logic [TOKW-1:0] pr_token,
    input  logic            pr_last,
    output logic            pr_ready,
    input  logic [255:0]    mac_key,
    output logic            out_valid,
    output logic [TOKW-1:0] out_token,
    output logic            auth_fail,
    output logic [7:0]      status,
    output logic [7:0]      illegal_cmd_count,
    output logic [31:0]     batch_ctr
);

  localparam int unsigned IMAGE_BYTES = VOCAB * D + CTX * D + 3 * DH * D + D * DH + DFF * D + D * DFF + VOCAB * D;
  localparam int unsigned AW          = $clog2(IMAGE_BYTES);
  localparam int unsigned LENW        = $clog2(CTX + 1);
  localparam int unsigned PW          = $clog2(CTX);
  localparam logic [2:0]  WA_READY    = 3'd4;  // status encoding shared with awic_top

  logic       core_busy, core_done, grant;
  logic [2:0] gate_state;
  logic       legal_op, run_cmd, erase_cmd, reject_now;

  assign legal_op   = (cmd_op == awic_pkg::OP_RUN) || (cmd_op == awic_pkg::OP_ERASE);
  assign run_cmd    = cmd_valid && (cmd_op == awic_pkg::OP_RUN) && !core_busy && (gate_state == 3'd0);
  assign erase_cmd  = cmd_valid && (cmd_op == awic_pkg::OP_ERASE);
  assign reject_now = cmd_valid && (!legal_op || !(run_cmd || erase_cmd));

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

  logic [AW-1:0] rom_raddr;
  logic [7:0]    rom_rdata;
  hwic_weight_rom #(.AW(AW)) u_rom (
      .clk  (clk),
      .raddr(rom_raddr),
      .rdata(rom_rdata)
  );

  logic [CTX-1:0][TOKW-1:0] prompt_tokens;
  logic [LENW-1:0]          prompt_len;
  logic [31:0]              expected_ctr;

  awic_batch_gate #(.VOCAB(VOCAB), .CTX(CTX), .TOKW(TOKW), .LENW(LENW)) u_gate (
      .clk          (clk),
      .rst_n        (rst_n),
      .run_cmd      (run_cmd),
      .erase_cmd    (erase_cmd),
      .weights_ok   (1'b1),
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

  awic_core #(
      .VOCAB(VOCAB), .CTX(CTX), .D(D), .DH(DH), .DFF(DFF),
      .TOKW(TOKW), .LENW(LENW), .PW(PW), .AW(AW)
  ) u_core (
      .clk          (clk),
      .rst_n        (rst_n),
      .start        (grant),
      .erase        (erase_cmd),
      .prompt_tokens(prompt_tokens),
      .prompt_len   (prompt_len),
      .wmem_raddr   (rom_raddr),
      .wmem_rdata   (rom_rdata),
      .out_valid    (out_valid),
      .out_token    (out_token),
      .busy         (core_busy),
      .done         (core_done)
  );

  assign cmd_reject        = cmd_reject_q;
  assign illegal_cmd_count = illegal_cnt_q;
  assign status            = {WA_READY, gate_state, core_busy, 1'b0};
  assign batch_ctr         = expected_ctr;

endmodule
