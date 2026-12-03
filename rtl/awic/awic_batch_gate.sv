// SPDX-License-Identifier: Apache-2.0
// awic_batch_gate — per-batch execution authorization (classifier signature gate, silicon side).
//
// The FlexHEG secure processor verifies the CPU-TEE inference classifier's Ed25519 authorization in
// firmware and hands the AWIC a ticket {batch_ctr, tag} with
//     tag = HMAC-SHA256(K_session, "AWB1" || batch_ctr[31:0] (BE) || n_tokens[7:0] || tokens[n])
// This gate recomputes the HMAC over the prompt tokens it actually received and grants execution only
// if the tag matches (full-width constant-time comparison) AND batch_ctr == expected_ctr (anti-replay;
// K_session is fresh every power cycle so tickets cannot be replayed across resets either). Without a
// valid ticket the inference pipeline never starts: the gate simply stalls.
//
//   IDLE --run--> TICKET --tk_valid--> PROMPT --pr_last--> MAC --done--> CHECK --ok--> RUN --core_done--> IDLE
//                                                                         CHECK --bad--> IDLE (auth_fail)
module awic_batch_gate #(
    parameter int unsigned VOCAB = 16,
    parameter int unsigned CTX   = 8,
    parameter int unsigned TOKW  = 4,
    parameter int unsigned LENW  = 4
) (
    input  logic                     clk,
    input  logic                     rst_n,
    input  logic                     run_cmd,
    input  logic                     erase_cmd,
    input  logic                     weights_ok,
    input  logic [255:0]             mac_key,
    input  logic                     tk_valid,
    input  logic [31:0]              tk_ctr,
    input  logic [255:0]             tk_tag,
    output logic                     tk_ready,
    input  logic                     pr_valid,
    input  logic [TOKW-1:0]          pr_token,
    input  logic                     pr_last,
    output logic                     pr_ready,
    input  logic                     core_done,
    output logic                     grant,
    output logic [CTX-1:0][TOKW-1:0] prompt_tokens,
    output logic [LENW-1:0]          prompt_len,
    output logic                     auth_fail,
    output logic [31:0]              expected_ctr,
    output logic [2:0]               state_o
);

  typedef enum logic [2:0] {
    G_IDLE   = 3'd0,
    G_TICKET = 3'd1,
    G_PROMPT = 3'd2,
    G_MAC    = 3'd3,
    G_WAIT   = 3'd4,
    G_CHECK  = 3'd5,
    G_RUN    = 3'd6
  } gate_state_t;

  localparam int unsigned   CTX_LAST_I = CTX - 1;
  localparam logic [LENW-1:0] CTX_LAST = CTX_LAST_I[LENW-1:0];
  localparam int unsigned   VOCAB_I    = VOCAB;
  localparam logic [TOKW:0] VOCAB_W    = VOCAB_I[TOKW:0];
  localparam logic [31:0]   CTR_MAX    = 32'hffff_ffff;

  gate_state_t                 state_q;
  logic [31:0]                 ctr_q;           // ticket counter under evaluation
  logic [255:0]                tag_q;           // ticket tag under evaluation
  logic [CTX-1:0][TOKW-1:0]    tokens_q;
  logic [LENW-1:0]             len_q;
  logic                        bad_token_q;     // a token outside the vocabulary was received
  logic [4:0]                  idx_q;           // MAC message byte index
  logic                        tag_ok_q, ctr_ok_q;
  logic [31:0]                 expected_ctr_q;
  logic                        grant_q, fail_q;

  // ---------------------------------------------------------------------------------------------
  // HMAC engine
  // ---------------------------------------------------------------------------------------------
  logic         mac_start, mac_valid, mac_last, mac_ready, mac_busy, mac_done;
  logic [7:0]   mac_byte;
  logic [255:0] mac_tag;

  hmac_sha256 u_hmac (
      .clk      (clk),
      .rst_n    (rst_n),
      .start    (mac_start),
      .key      (mac_key),
      .msg_valid(mac_valid),
      .msg_byte (mac_byte),
      .msg_last (mac_last),
      .msg_ready(mac_ready),
      .busy     (mac_busy),
      .done     (mac_done),
      .tag      (mac_tag)
  );

  // Message bytes: 0..3 magic, 4..7 counter (big-endian), 8 token count, 9.. tokens.
  localparam int unsigned POSW = (CTX > 1) ? $clog2(CTX) : 1;  // prompt-position width
  logic [POSW-1:0] tok_pos;
  logic [4:0]      word_msb;       // MSB of big-endian byte idx_q[1:0] within a 32-bit word
  logic [7:0]      len_byte, tok_byte;
  logic [5:0]      msg_last_idx;
  assign tok_pos      = POSW'(idx_q - 5'd9);
  assign word_msb     = {~idx_q[1:0], 3'b111};
  assign len_byte     = {{(8 - LENW){1'b0}}, len_q};
  assign tok_byte     = {{(8 - TOKW){1'b0}}, tokens_q[tok_pos]};
  assign msg_last_idx = 6'd8 + {{(6 - LENW){1'b0}}, len_q};

  always_comb begin
    if (idx_q < 5'd4) begin
      mac_byte = awic_pkg::BATCH_MAGIC[word_msb -: 8];
    end else if (idx_q < 5'd8) begin
      mac_byte = ctr_q[word_msb -: 8];
    end else if (idx_q == 5'd8) begin
      mac_byte = len_byte;
    end else begin
      mac_byte = tok_byte;
    end
  end

  logic prompt_accept, prompt_overflow, prompt_bad_token;
  assign prompt_accept    = (state_q == G_PROMPT) && pr_valid;
  assign prompt_overflow  = prompt_accept && !pr_last && (len_q == CTX_LAST);
  assign prompt_bad_token = ({1'b0, pr_token} >= VOCAB_W);

  assign mac_start = prompt_accept && pr_last && !prompt_overflow;
  assign mac_valid = (state_q == G_MAC);
  assign mac_last  = (state_q == G_MAC) && ({1'b0, idx_q} == msg_last_idx);
  assign tk_ready  = (state_q == G_TICKET);
  assign pr_ready  = (state_q == G_PROMPT);

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      state_q        <= G_IDLE;
      ctr_q          <= '0;
      tag_q          <= '0;
      tokens_q       <= '0;
      len_q          <= '0;
      bad_token_q    <= 1'b0;
      idx_q          <= '0;
      tag_ok_q       <= 1'b0;
      ctr_ok_q       <= 1'b0;
      expected_ctr_q <= '0;
      grant_q        <= 1'b0;
      fail_q         <= 1'b0;
    end else begin
      grant_q <= 1'b0;
      fail_q  <= 1'b0;
      if (erase_cmd || (!weights_ok && (state_q != G_IDLE))) begin
        state_q     <= G_IDLE;
        tokens_q    <= '0;
        len_q       <= '0;
        tag_q       <= '0;
        ctr_q       <= '0;
        bad_token_q <= 1'b0;
        tag_ok_q    <= 1'b0;
        ctr_ok_q    <= 1'b0;
      end else begin
        case (state_q)
          G_IDLE: begin
            if (run_cmd && weights_ok) begin
              state_q     <= G_TICKET;
              tokens_q    <= '0;
              len_q       <= '0;
              bad_token_q <= 1'b0;
            end
          end
          G_TICKET: begin
            if (tk_valid) begin
              ctr_q   <= tk_ctr;
              tag_q   <= tk_tag;
              state_q <= G_PROMPT;
            end
          end
          G_PROMPT: begin
            if (prompt_accept) begin
              tokens_q[len_q[$clog2(CTX)-1:0]] <= pr_token;
              len_q       <= len_q + 1'b1;
              bad_token_q <= bad_token_q | prompt_bad_token;
              if (prompt_overflow) begin
                state_q <= G_IDLE;  // more than CTX tokens: reject the batch
                fail_q  <= 1'b1;
              end else if (pr_last) begin
                state_q <= G_MAC;
                idx_q   <= '0;
              end
            end
          end
          G_MAC: begin
            if (mac_ready) begin
              if (mac_last) begin
                state_q <= G_WAIT;
              end else begin
                idx_q <= idx_q + 5'd1;
              end
            end
          end
          G_WAIT: begin
            if (mac_done) begin
              tag_ok_q <= ~|(mac_tag ^ tag_q);
              ctr_ok_q <= (ctr_q == expected_ctr_q) && (expected_ctr_q != CTR_MAX);
              state_q  <= G_CHECK;
            end else if (!mac_busy) begin
              state_q <= G_IDLE;  // MAC engine idle without a result: fault, fail closed
              fail_q  <= 1'b1;
            end
          end
          G_CHECK: begin
            if (tag_ok_q && ctr_ok_q && !bad_token_q && weights_ok) begin
              grant_q        <= 1'b1;
              expected_ctr_q <= expected_ctr_q + 32'd1;
              state_q        <= G_RUN;
            end else begin
              fail_q  <= 1'b1;
              state_q <= G_IDLE;
            end
            tag_q <= '0;
          end
          G_RUN: begin
            if (core_done) begin
              state_q  <= G_IDLE;
              tokens_q <= '0;
              len_q    <= '0;
            end
          end
          default: state_q <= G_IDLE;
        endcase
      end
    end
  end

  assign grant         = grant_q;
  assign auth_fail     = fail_q;
  assign prompt_tokens = tokens_q;
  assign prompt_len    = len_q;
  assign expected_ctr  = expected_ctr_q;
  assign state_o       = state_q;

`ifdef FORMAL
  localparam int unsigned     F_CTX_I   = CTX;
  localparam logic [LENW-1:0] F_CTX_LEN = F_CTX_I[LENW-1:0];
  logic f_past_valid = 1'b0;
  always_ff @(posedge clk) f_past_valid <= 1'b1;
  initial assume (!rst_n);

  always_comb begin
    if (rst_n) begin
      assert (state_q <= G_RUN);
      // Prompt-length bookkeeping (inductive strengthening): empty when the ticket is awaited, below
      // the context while tokens stream in, never above the context, non-empty after the prompt.
      assert (len_q <= F_CTX_LEN);
      if (state_q == G_TICKET) assert (len_q == '0);
      if (state_q == G_PROMPT) assert (len_q <= CTX_LAST);
      if ((state_q == G_MAC) || (state_q == G_WAIT) || (state_q == G_CHECK) || (state_q == G_RUN))
        assert (len_q != '0);
      // Non-vacuity: a batch can be granted and a batch can be refused.
      cover (grant);
      cover (auth_fail);
    end
  end

  always_ff @(posedge clk) begin
    if (f_past_valid && rst_n && $past(rst_n)) begin
      // A grant is issued only from CHECK with a matching tag, the expected counter, valid tokens
      // and authenticated weights.
      if (grant) begin
        assert ($past(state_q) == G_CHECK);
        assert ($past(tag_ok_q) && $past(ctr_ok_q) && !$past(bad_token_q) && $past(weights_ok));
      end
      // The anti-replay counter advances by exactly one per grant and never otherwise.
      if (grant) assert (expected_ctr_q == $past(expected_ctr_q) + 32'd1);
      else assert (expected_ctr_q == $past(expected_ctr_q));
      // The counter never wraps: a grant can only happen below the maximum.
      if (grant) assert ($past(expected_ctr_q) != CTR_MAX);
      // ctr_ok is only ever computed against the live expected counter.
      if ($past(state_q) == G_WAIT && state_q == G_CHECK)
        assert (ctr_ok_q == (($past(ctr_q) == $past(expected_ctr_q)) && ($past(expected_ctr_q) != CTR_MAX)));
      // RUN is entered only together with a grant.
      if ((state_q == G_RUN) && ($past(state_q) != G_RUN)) assert (grant);
    end
  end
`endif

endmodule
