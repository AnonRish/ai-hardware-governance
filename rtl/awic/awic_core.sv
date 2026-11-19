// SPDX-License-Identifier: Apache-2.0
// awic_core — hardwired single-layer transformer inference sequencer with greedy decoding.
//
// Per position t (prompt positions first, then generated ones until the context is full):
//   EMB   x  = sat8(E[tok_t] + P[t])                (weight-store reads)
//   Q,K,V q  = rq(Wq x), k_t = rq(Wk x), v_t = rq(Wv x)   -> k_t, v_t written into the attention caches
//   ATTN  a  = attention(q, K[0..t], V[0..t])       (only dynamic matmuls; internal to awic_attention)
//   O     h1 = sat8(x + rq(Wo a))
//   FF    f  = relu(rq(W1 h1)); h2 = sat8(h1 + rq(W2 f))
//   LOGIT logits = Wu h2; token = argmax (lowest index on ties)  -- only for t >= prompt_len - 1
// The schedule is data-independent (fixed loop bounds), so neither timing nor control flow depends on
// activations, and the only data that leaves the core is the argmax token on out_token.
module awic_core #(
    parameter int unsigned VOCAB = 16,
    parameter int unsigned CTX   = 8,
    parameter int unsigned D     = 8,
    parameter int unsigned DH    = 8,
    parameter int unsigned DFF   = 16,
    parameter int unsigned TOKW  = 4,
    parameter int unsigned LENW  = 4,
    parameter int unsigned PW    = 3,
    parameter int unsigned AW    = 10
) (
    input  logic                     clk,
    input  logic                     rst_n,
    input  logic                     start,
    input  logic                     erase,
    input  logic [CTX-1:0][TOKW-1:0] prompt_tokens,
    input  logic [LENW-1:0]          prompt_len,
    output logic [AW-1:0]            wmem_raddr,
    input  logic [7:0]               wmem_rdata,
    output logic                     out_valid,
    output logic [TOKW-1:0]          out_token,
    output logic                     busy,
    output logic                     done
);

  localparam int unsigned MAXN = 16;

  // Weight-image byte offsets (row-major, order E P Wq Wk Wv Wo W1 W2 Wu).
  localparam int unsigned OFF_E  = 0;
  localparam int unsigned OFF_P  = OFF_E + VOCAB * D;
  localparam int unsigned OFF_WQ = OFF_P + CTX * D;
  localparam int unsigned OFF_WK = OFF_WQ + DH * D;
  localparam int unsigned OFF_WV = OFF_WK + DH * D;
  localparam int unsigned OFF_WO = OFF_WV + DH * D;
  localparam int unsigned OFF_W1 = OFF_WO + D * DH;
  localparam int unsigned OFF_W2 = OFF_W1 + DFF * D;
  localparam int unsigned OFF_WU = OFF_W2 + D * DFF;

  localparam logic [AW-1:0] B_E  = OFF_E[AW-1:0];
  localparam logic [AW-1:0] B_P  = OFF_P[AW-1:0];
  localparam logic [AW-1:0] B_WQ = OFF_WQ[AW-1:0];
  localparam logic [AW-1:0] B_WK = OFF_WK[AW-1:0];
  localparam logic [AW-1:0] B_WV = OFF_WV[AW-1:0];
  localparam logic [AW-1:0] B_WO = OFF_WO[AW-1:0];
  localparam logic [AW-1:0] B_W1 = OFF_W1[AW-1:0];
  localparam logic [AW-1:0] B_W2 = OFF_W2[AW-1:0];
  localparam logic [AW-1:0] B_WU = OFF_WU[AW-1:0];
  localparam logic [AW-1:0] D_W  = D[AW-1:0];

  localparam logic [4:0]      N_D     = D[4:0];
  localparam logic [4:0]      N_DH    = DH[4:0];
  localparam logic [4:0]      N_DFF   = DFF[4:0];
  localparam logic [4:0]      N_VOCAB = VOCAB[4:0];
  localparam int unsigned     CTX_LAST_I = CTX - 1;
  localparam logic [PW-1:0]   CTX_LAST   = CTX_LAST_I[PW-1:0];
  localparam int unsigned     EMB_LAST_I = 2 * D - 1;
  localparam logic [4:0]      EMB_LAST   = EMB_LAST_I[4:0];

  typedef enum logic [3:0] {
    P_IDLE  = 4'd0,
    P_CLEAR = 4'd1,
    P_EMB   = 4'd2,
    P_Q     = 4'd3,
    P_K     = 4'd4,
    P_KWR   = 4'd5,
    P_V     = 4'd6,
    P_VWR   = 4'd7,
    P_ATTN  = 4'd8,
    P_O     = 4'd9,
    P_FF1   = 4'd10,
    P_FF2   = 4'd11,
    P_LOGIT = 4'd12,
    P_EMIT  = 4'd13,
    P_ADV   = 4'd14,
    P_DONE  = 4'd15
  } phase_t;

  phase_t                   phase_q;
  logic                     phase_entry_q;   // first cycle of the current phase
  logic [PW-1:0]            t_q;
  logic [LENW-1:0]          len_q;
  logic [CTX-1:0][TOKW-1:0] tok_q;
  logic [4:0]               emb_issue_q;
  logic                     emb_issuing_q, emb_cap_q;
  logic [4:0]               emb_cap_idx_q;

  (* hwgov_class = "activation" *)  logic [D-1:0][7:0]   x_q;
  (* hwgov_class = "activation" *)  logic [D-1:0][7:0]   h1_q;
  (* hwgov_class = "activation" *)  logic [D-1:0][7:0]   h2_q;
  (* hwgov_class = "activation" *)  logic [DFF-1:0][7:0] f_q;
  (* hwgov_class = "dyn_operand" *) logic [DH-1:0][7:0]  q_q;
  (* hwgov_class = "dyn_operand" *) logic [DH-1:0][7:0]  kv_q;
  (* hwgov_class = "activation" *)  logic signed [31:0]  best_val_q;
  (* hwgov_class = "token_out" *)   logic [TOKW-1:0]     best_idx_q;
  (* hwgov_class = "token_out" *)   logic [TOKW-1:0]     out_tok_q;
  logic                     out_valid_q, done_q;

  // ---------------------------------------------------------------------------------------------
  // Matrix-vector engine
  // ---------------------------------------------------------------------------------------------
  logic                    mv_start, mv_row_valid, mv_done;
  logic [AW-1:0]           mv_base, mv_raddr;
  logic [4:0]              mv_rows, mv_cols;
  logic [MAXN-1:0][7:0]    mv_x;
  logic [3:0]              mv_row_idx;
  logic signed [31:0]      mv_row_acc;

  awic_matvec #(.AW(AW), .MAXN(MAXN)) u_matvec (
      .clk      (clk),
      .rst_n    (rst_n),
      .start    (mv_start),
      .base     (mv_base),
      .rows     (mv_rows),
      .cols     (mv_cols),
      .x_vec    (mv_x),
      .rd_addr  (mv_raddr),
      .rd_data  (wmem_rdata),
      .row_valid(mv_row_valid),
      .row_idx  (mv_row_idx),
      .row_acc  (mv_row_acc),
      .done     (mv_done)
  );

  // ---------------------------------------------------------------------------------------------
  // Attention unit
  // ---------------------------------------------------------------------------------------------
  logic               at_clear, at_k_we, at_v_we, at_start, at_busy, at_done;
  logic [DH-1:0][7:0] at_a;

  awic_attention #(.CTX(CTX), .DH(DH), .PW(PW)) u_attention (
      .clk   (clk),
      .rst_n (rst_n),
      .clear (at_clear),
      .k_we  (at_k_we),
      .v_we  (at_v_we),
      .wr_pos(t_q),
      .wr_vec(kv_q),
      .start (at_start),
      .t     (t_q),
      .q_vec (q_q),
      .busy  (at_busy),
      .done  (at_done),
      .a_vec (at_a)
  );

  // Caches are wiped before every batch, on erase, and as soon as a batch completes.
  assign at_clear = (start && (phase_q == P_IDLE)) || erase || (phase_q == P_DONE);
  assign at_k_we  = (phase_q == P_KWR);
  assign at_v_we  = (phase_q == P_VWR);
  assign at_start = (phase_q == P_ATTN) && phase_entry_q;

  // Matvec descriptor for the current phase (hardwired table; not reachable from any input).
  logic run_mv_phase;
  always_comb begin
    mv_base      = '0;
    mv_rows      = '0;
    mv_cols      = '0;
    mv_x         = '0;
    run_mv_phase = 1'b1;
    case (phase_q)
      P_Q: begin
        mv_base = B_WQ; mv_rows = N_DH; mv_cols = N_D;
        for (int unsigned i = 0; i < D; i++) mv_x[i] = x_q[i];
      end
      P_K: begin
        mv_base = B_WK; mv_rows = N_DH; mv_cols = N_D;
        for (int unsigned i = 0; i < D; i++) mv_x[i] = x_q[i];
      end
      P_V: begin
        mv_base = B_WV; mv_rows = N_DH; mv_cols = N_D;
        for (int unsigned i = 0; i < D; i++) mv_x[i] = x_q[i];
      end
      P_O: begin
        mv_base = B_WO; mv_rows = N_D; mv_cols = N_DH;
        for (int unsigned i = 0; i < DH; i++) mv_x[i] = at_a[i];
      end
      P_FF1: begin
        mv_base = B_W1; mv_rows = N_DFF; mv_cols = N_D;
        for (int unsigned i = 0; i < D; i++) mv_x[i] = h1_q[i];
      end
      P_FF2: begin
        mv_base = B_W2; mv_rows = N_D; mv_cols = N_DFF;
        for (int unsigned i = 0; i < DFF; i++) mv_x[i] = f_q[i];
      end
      P_LOGIT: begin
        mv_base = B_WU; mv_rows = N_VOCAB; mv_cols = N_D;
        for (int unsigned i = 0; i < D; i++) mv_x[i] = h2_q[i];
      end
      P_IDLE, P_CLEAR, P_EMB, P_KWR, P_VWR, P_ATTN, P_EMIT, P_ADV, P_DONE: run_mv_phase = 1'b0;
      default: run_mv_phase = 1'b0;
    endcase
  end
  assign mv_start = run_mv_phase && phase_entry_q;

  // ---------------------------------------------------------------------------------------------
  // Embedding read addresses: E row for the current token, then P row for the current position.
  // ---------------------------------------------------------------------------------------------
  logic [AW-1:0] e_row_base, p_row_base, emb_addr;
  logic [TOKW-1:0] tok_now;
  assign tok_now    = tok_q[t_q];
  assign e_row_base = B_E + ({{(AW - TOKW){1'b0}}, tok_now} * D_W);
  assign p_row_base = B_P + ({{(AW - PW){1'b0}}, t_q} * D_W);
  always_comb begin
    if (emb_issue_q < N_D) begin
      emb_addr = e_row_base + {{(AW - 5){1'b0}}, emb_issue_q};
    end else begin
      emb_addr = p_row_base + {{(AW - 5){1'b0}}, emb_issue_q - N_D};
    end
  end
  // Fail-safe bound: whatever the sequencer state (including fault-injected encodings), the weight
  // store is never addressed outside the image.
  localparam int unsigned   IMG_LAST_I = OFF_WU + VOCAB * D - 1;
  localparam logic [AW-1:0] IMG_LAST   = IMG_LAST_I[AW-1:0];
  logic [AW-1:0] raddr_raw;
  assign raddr_raw  = (phase_q == P_EMB) ? emb_addr : mv_raddr;
  assign wmem_raddr = (raddr_raw > IMG_LAST) ? IMG_LAST : raddr_raw;

  logic [3:0] cap_elem;
  assign cap_elem = (emb_cap_idx_q < N_D) ? emb_cap_idx_q[3:0] : (emb_cap_idx_q[3:0] - N_D[3:0]);

  logic [LENW-1:0] t_ext;
  assign t_ext = {{(LENW - PW){1'b0}}, t_q};
  logic emits_here;
  assign emits_here = ((t_ext + 1'b1) >= len_q);

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      phase_q       <= P_IDLE;
      phase_entry_q <= 1'b0;
      t_q           <= '0;
      len_q         <= '0;
      tok_q         <= '0;
      emb_issue_q   <= '0;
      emb_issuing_q <= 1'b0;
      emb_cap_q     <= 1'b0;
      emb_cap_idx_q <= '0;
      x_q           <= '0;
      h1_q          <= '0;
      h2_q          <= '0;
      f_q           <= '0;
      q_q           <= '0;
      kv_q          <= '0;
      best_val_q    <= '0;
      best_idx_q    <= '0;
      out_tok_q     <= '0;
      out_valid_q   <= 1'b0;
      done_q        <= 1'b0;
    end else begin
      out_valid_q   <= 1'b0;
      done_q        <= 1'b0;
      phase_entry_q <= 1'b0;
      if (erase) begin
        phase_q       <= P_IDLE;
        t_q           <= '0;
        len_q         <= '0;
        tok_q         <= '0;
        emb_issuing_q <= 1'b0;
        emb_cap_q     <= 1'b0;
        x_q           <= '0;
        h1_q          <= '0;
        h2_q          <= '0;
        f_q           <= '0;
        q_q           <= '0;
        kv_q          <= '0;
        best_val_q    <= '0;
        best_idx_q    <= '0;
        out_tok_q     <= '0;
      end else begin
        case (phase_q)
          P_IDLE: begin
            if (start) begin
              tok_q         <= prompt_tokens;
              len_q         <= prompt_len;
              t_q           <= '0;
              phase_q       <= P_CLEAR;
              phase_entry_q <= 1'b1;
            end
          end
          P_CLEAR: begin
            if (!at_busy && !phase_entry_q) begin
              phase_q       <= P_EMB;
              phase_entry_q <= 1'b1;
              emb_issue_q   <= '0;
              emb_issuing_q <= 1'b1;
            end
          end
          P_EMB: begin
            // Issue 2*D reads; capture each byte one cycle later.
            emb_cap_q     <= emb_issuing_q;
            emb_cap_idx_q <= emb_issue_q;
            if (emb_issuing_q) begin
              if (emb_issue_q == EMB_LAST) emb_issuing_q <= 1'b0;
              else emb_issue_q <= emb_issue_q + 5'd1;
            end
            if (emb_cap_q) begin
              if (emb_cap_idx_q < N_D) begin
                x_q[cap_elem] <= wmem_rdata;
              end else begin
                x_q[cap_elem] <= awic_pkg::sat_add8(x_q[cap_elem], wmem_rdata);
              end
              if (emb_cap_idx_q == EMB_LAST) begin
                phase_q       <= P_Q;
                phase_entry_q <= 1'b1;
              end
            end
          end
          P_Q, P_K, P_V, P_O, P_FF1, P_FF2, P_LOGIT: begin
            if (mv_row_valid) begin
              case (phase_q)
                P_Q:   q_q[mv_row_idx]  <= awic_pkg::rq_proj(mv_row_acc);
                P_K:   kv_q[mv_row_idx] <= awic_pkg::rq_proj(mv_row_acc);
                P_V:   kv_q[mv_row_idx] <= awic_pkg::rq_proj(mv_row_acc);
                P_O:   h1_q[mv_row_idx] <= awic_pkg::sat_add8(x_q[mv_row_idx], awic_pkg::rq_proj(mv_row_acc));
                P_FF1: f_q[mv_row_idx]  <= awic_pkg::relu8(awic_pkg::rq_proj(mv_row_acc));
                P_FF2: h2_q[mv_row_idx] <= awic_pkg::sat_add8(h1_q[mv_row_idx], awic_pkg::rq_proj(mv_row_acc));
                P_LOGIT: begin
                  if ((mv_row_idx == 4'd0) || (mv_row_acc > best_val_q)) begin
                    best_val_q <= mv_row_acc;
                    best_idx_q <= mv_row_idx[TOKW-1:0];
                  end
                end
                P_IDLE, P_CLEAR, P_EMB, P_KWR, P_VWR, P_ATTN, P_EMIT, P_ADV, P_DONE: ;
                default: ;
              endcase
            end
            if (mv_done) begin
              phase_entry_q <= 1'b1;
              case (phase_q)
                P_Q:     phase_q <= P_K;
                P_K:     phase_q <= P_KWR;
                P_V:     phase_q <= P_VWR;
                P_O:     phase_q <= P_FF1;
                P_FF1:   phase_q <= P_FF2;
                P_FF2:   phase_q <= emits_here ? P_LOGIT : P_ADV;
                P_LOGIT: phase_q <= P_EMIT;
                P_IDLE, P_CLEAR, P_EMB, P_KWR, P_VWR, P_ATTN, P_EMIT, P_ADV, P_DONE: phase_q <= P_IDLE;
                default: phase_q <= P_IDLE;
              endcase
            end
          end
          P_KWR: begin
            phase_q       <= P_V;
            phase_entry_q <= 1'b1;
          end
          P_VWR: begin
            phase_q       <= P_ATTN;
            phase_entry_q <= 1'b1;
          end
          P_ATTN: begin
            if (at_done) begin
              phase_q       <= P_O;
              phase_entry_q <= 1'b1;
            end
          end
          P_EMIT: begin
            out_valid_q <= 1'b1;
            out_tok_q   <= best_idx_q;
            if (t_q != CTX_LAST) tok_q[t_q + 1'b1] <= best_idx_q;
            phase_q <= P_ADV;
          end
          P_ADV: begin
            if (t_q == CTX_LAST) begin
              phase_q <= P_DONE;
            end else begin
              t_q           <= t_q + 1'b1;
              phase_q       <= P_EMB;
              phase_entry_q <= 1'b1;
              emb_issue_q   <= '0;
              emb_issuing_q <= 1'b1;
            end
          end
          P_DONE: begin
            done_q  <= 1'b1;
            phase_q <= P_IDLE;
            tok_q   <= '0;
            x_q     <= '0;
            h1_q    <= '0;
            h2_q    <= '0;
            f_q     <= '0;
            q_q     <= '0;
            kv_q    <= '0;
          end
          default: phase_q <= P_IDLE;
        endcase
      end
    end
  end

  assign out_valid = out_valid_q;
  assign out_token = out_valid_q ? out_tok_q : '0;
  assign busy      = (phase_q != P_IDLE);
  assign done      = done_q;

`ifdef FORMAL
  initial assume (!rst_n);
  always_comb begin
    if (rst_n) begin
      // K/V caches are written only in the dedicated write phases, from the projection result.
      if (at_k_we) assert (phase_q == P_KWR);
      if (at_v_we) assert (phase_q == P_VWR);
      // The attention unit starts only in the attention phase.
      if (at_start) assert (phase_q == P_ATTN);
      // Data leaves the core only as an emitted token, and is zero otherwise.
      if (!out_valid) assert (out_token == '0);
      // The matvec engine is only ever started from the hardwired descriptor table.
      if (mv_start) assert (mv_rows != 5'd0 && mv_cols != 5'd0 && mv_rows <= 5'd16 && mv_cols <= 5'd16);
      // The weight store is never addressed outside the image.
      assert (wmem_raddr <= IMG_LAST);
      // Non-vacuity: the K-cache write phase and the attention start are reachable (token emission
      // itself is demonstrated concretely by the CXXRTL co-simulation suite).
      cover (at_k_we);
      cover (at_start);
    end
  end
`endif

endmodule
