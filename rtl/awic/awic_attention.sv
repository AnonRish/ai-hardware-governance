// SPDX-License-Identifier: Apache-2.0
// awic_attention — fused single-head causal attention: a = softmax~(q . K^T) . V  (HP §4.2).
//
// This is the only place where dynamic matrix multiplication happens. Anti-GEMM-laundering design:
//   * q_vec comes from the Wq projection stage, and the K/V caches can be written only by the Wk/Wv
//     projection stages (or zeroed by `clear`): both operands of q.K^T are populated directly from
//     previous internal operations.
//   * scores, exponent weights, normalizer, reciprocal and the attended vector never leave this
//     module except as `a_vec`, which is routed directly into the Wo projection stage.
//   * there is no read port to the caches or the score registers from outside this module.
//
// Arithmetic (bit-exact with hwgov.awic.model):
//   s_j = q . k_j (int32, j <= t);  d_j = min((max_j s - s_j) >>> 5, 9);  e_j = 256 >> d_j
//   S = sum e_j;  r = floor(65536 / S) (restoring division);  a_i = clamp8((sum_j e_j v_ji * r + 2^15) >>> 16)
module awic_attention #(
    parameter int unsigned CTX = 8,
    parameter int unsigned DH  = 8,
    parameter int unsigned PW  = 3
) (
    input  logic               clk,
    input  logic               rst_n,
    input  logic               clear,
    input  logic               k_we,
    input  logic               v_we,
    input  logic [PW-1:0]      wr_pos,
    input  logic [DH-1:0][7:0] wr_vec,
    input  logic               start,
    input  logic [PW-1:0]      t,
    input  logic [DH-1:0][7:0] q_vec,
    output logic               busy,
    output logic               done,
    output logic [DH-1:0][7:0] a_vec
);

  typedef enum logic [2:0] {
    A_IDLE  = 3'd0,
    A_CLEAR = 3'd1,
    A_SCORE = 3'd2,
    A_EXP   = 3'd3,
    A_DIV   = 3'd4,
    A_AV    = 3'd5
  } a_state_t;

  localparam int unsigned   DH_LAST_I  = DH - 1;
  localparam logic [3:0]    DH_LAST    = DH_LAST_I[3:0];
  localparam int unsigned   CTX_LAST_I = CTX - 1;
  localparam logic [PW-1:0] CTX_LAST   = CTX_LAST_I[PW-1:0];

  (* hwgov_class = "dyn_operand" *) logic [DH-1:0][7:0] k_mem [CTX];
  (* hwgov_class = "dyn_operand" *) logic [DH-1:0][7:0] v_mem [CTX];
  (* hwgov_class = "dyn_operand" *) logic [DH-1:0][7:0] q_q;
  (* hwgov_class = "dyn_result" *)  logic [CTX-1:0][31:0] s_q;
  (* hwgov_class = "dyn_result" *)  logic [CTX-1:0][8:0]  e_q;
  (* hwgov_class = "dyn_result" *)  logic signed [31:0]   max_q;
  (* hwgov_class = "dyn_result" *)  logic signed [31:0]   acc_q;
  (* hwgov_class = "dyn_result" *)  logic [12:0]          sum_q;
  // Division widths: S = sum_q lies in [256, 256 * CTX] (the maximum score always contributes e = 256), so
  // the remainder (< S <= 4096 for CTX <= 16) fits 12 bits and r = floor(65536 / S) <= 256 fits 9 bits.
  // The 17 restoring steps shift through a 9-bit quotient register, which ends holding r exactly.
  (* hwgov_class = "dyn_result" *)  logic [11:0]          rem_q;
  (* hwgov_class = "dyn_result" *)  logic [8:0]           quo_q;
  (* hwgov_class = "dyn_result" *)  logic [DH-1:0][7:0]   a_q;

  a_state_t      state_q;
  logic [PW-1:0] t_q, j_q;
  logic [3:0]    i_q;
  logic [4:0]    bit_q;
  logic          done_q;

  // ---------------------------------------------------------------------------------------------
  // K/V cache write port: projection writes while idle, zero fill while clearing.
  // ---------------------------------------------------------------------------------------------
  logic               mem_we_k, mem_we_v;
  logic [PW-1:0]      mem_waddr;
  logic [DH-1:0][7:0] mem_wdata;
  always_comb begin
    if (state_q == A_CLEAR) begin
      mem_we_k  = 1'b1;
      mem_we_v  = 1'b1;
      mem_waddr = j_q;
      mem_wdata = '0;
    end else begin
      mem_we_k  = k_we && (state_q == A_IDLE);
      mem_we_v  = v_we && (state_q == A_IDLE);
      mem_waddr = wr_pos;
      mem_wdata = wr_vec;
    end
  end

  always_ff @(posedge clk) begin
    if (mem_we_k) k_mem[mem_waddr] <= mem_wdata;
    if (mem_we_v) v_mem[mem_waddr] <= mem_wdata;
  end

  logic [DH-1:0][7:0] k_row, v_row;
  assign k_row = k_mem[j_q];
  assign v_row = v_mem[j_q];

  // ---------------------------------------------------------------------------------------------
  // Datapath
  // ---------------------------------------------------------------------------------------------
  logic signed [15:0] qk_prod;
  logic signed [31:0] qk_acc_next;
  assign qk_prod     = $signed(q_q[i_q]) * $signed(k_row[i_q]);
  assign qk_acc_next = acc_q + $signed({{16{qk_prod[15]}}, qk_prod});

  logic signed [31:0] diff, dsh;
  logic [3:0]         dcl;
  logic [8:0]         e_new;
  assign diff  = max_q - $signed(s_q[j_q]);
  assign dsh   = diff >>> awic_pkg::SCORE_SHIFT;
  assign dcl   = (dsh > awic_pkg::EXP_CLIP) ? 4'd9 : dsh[3:0];
  assign e_new = 9'd256 >> dcl;

  logic [12:0] rem_shift;
  logic        quo_bit;
  assign rem_shift = {rem_q, (bit_q == 5'd16)};
  assign quo_bit   = (rem_shift >= sum_q);

  logic [7:0]         v_elem;  // V[j][i]
  logic signed [17:0] ev_prod;
  logic signed [31:0] av_acc_next;
  logic signed [39:0] scaled;
  logic signed [31:0] rounded;  // a 40-bit value >>> 16 has 24 significant bits: the truncation is lossless
  assign v_elem      = v_row[i_q];
  assign ev_prod     = $signed({1'b0, e_q[j_q]}) * $signed({{2{v_elem[7]}}, v_elem});
  assign av_acc_next = acc_q + $signed({{14{ev_prod[17]}}, ev_prod});
  assign scaled      = $signed({{8{av_acc_next[31]}}, av_acc_next}) * $signed({31'd0, quo_q});
  assign rounded     = 32'((scaled + awic_pkg::AV_ROUND) >>> 16);

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      state_q <= A_IDLE;
      t_q     <= '0;
      j_q     <= '0;
      i_q     <= '0;
      bit_q   <= '0;
      q_q     <= '0;
      s_q     <= '0;
      e_q     <= '0;
      max_q   <= '0;
      acc_q   <= '0;
      sum_q   <= '0;
      rem_q   <= '0;
      quo_q   <= '0;
      a_q     <= '0;
      done_q  <= 1'b0;
    end else begin
      done_q <= 1'b0;
      if (clear) begin
        state_q <= A_CLEAR;
        j_q     <= '0;
        i_q     <= '0;
        q_q     <= '0;
        s_q     <= '0;
        e_q     <= '0;
        max_q   <= '0;
        acc_q   <= '0;
        sum_q   <= '0;
        rem_q   <= '0;
        quo_q   <= '0;
        a_q     <= '0;
      end else begin
        case (state_q)
          A_IDLE: begin
            if (start) begin
              q_q     <= q_vec;
              t_q     <= t;
              j_q     <= '0;
              i_q     <= '0;
              acc_q   <= '0;
              sum_q   <= '0;
              state_q <= A_SCORE;
            end
          end
          A_CLEAR: begin
            if (j_q == CTX_LAST) begin
              state_q <= A_IDLE;
              j_q     <= '0;
            end else begin
              j_q <= j_q + 1'b1;
            end
          end
          A_SCORE: begin
            if (i_q == DH_LAST) begin
              s_q[j_q] <= $unsigned(qk_acc_next);
              if ((j_q == '0) || (qk_acc_next > max_q)) max_q <= qk_acc_next;
              acc_q <= '0;
              i_q   <= '0;
              if (j_q == t_q) begin
                j_q     <= '0;
                state_q <= A_EXP;
              end else begin
                j_q <= j_q + 1'b1;
              end
            end else begin
              acc_q <= qk_acc_next;
              i_q   <= i_q + 4'd1;
            end
          end
          A_EXP: begin
            e_q[j_q] <= e_new;
            sum_q    <= sum_q + {4'd0, e_new};
            if (j_q == t_q) begin
              j_q     <= '0;
              rem_q   <= '0;
              quo_q   <= '0;
              bit_q   <= 5'd16;
              state_q <= A_DIV;
            end else begin
              j_q <= j_q + 1'b1;
            end
          end
          A_DIV: begin
            rem_q <= quo_bit ? 12'(rem_shift - sum_q) : rem_shift[11:0];
            quo_q <= {quo_q[7:0], quo_bit};
            if (bit_q == 5'd0) begin
              i_q     <= '0;
              j_q     <= '0;
              acc_q   <= '0;
              state_q <= A_AV;
            end else begin
              bit_q <= bit_q - 5'd1;
            end
          end
          A_AV: begin
            if (j_q == t_q) begin
              a_q[i_q] <= awic_pkg::clamp8(rounded);
              acc_q    <= '0;
              j_q      <= '0;
              if (i_q == DH_LAST) begin
                state_q <= A_IDLE;
                done_q  <= 1'b1;
              end else begin
                i_q <= i_q + 4'd1;
              end
            end else begin
              acc_q <= av_acc_next;
              j_q   <= j_q + 1'b1;
            end
          end
          default: state_q <= A_IDLE;
        endcase
      end
    end
  end

  assign busy  = (state_q != A_IDLE);
  assign done  = done_q;
  assign a_vec = a_q;

`ifdef FORMAL
  initial assume (!rst_n);
  always_comb begin
    if (rst_n) begin
      // Cache writes come only from the projection stage while idle, or zero fill during clear.
      if (mem_we_k || mem_we_v) assert ((state_q == A_IDLE) || (state_q == A_CLEAR));
      if (state_q == A_CLEAR) assert (mem_wdata == '0);
      assert (state_q <= A_AV);
      if (state_q != A_IDLE && state_q != A_CLEAR) assert (j_q <= t_q);
    end
  end
`endif

endmodule
