// SPDX-License-Identifier: Apache-2.0
// awic_matvec — fixed-weight matrix-vector engine: acc[r] = sum_c W[base + r*cols + c] * x[c].
//
// One signed int8 x int8 MAC per cycle, int32 accumulation. The weight operand always comes from the
// authenticated on-chip store (synchronous read, one cycle latency); the descriptor (base, rows,
// cols) comes only from the hardwired sequencer in awic_core. This is NOT a GEMM unit: neither
// operand of its multiplier is host-writable and no accumulator is host-readable.
module awic_matvec #(
    parameter int unsigned AW   = 10,
    parameter int unsigned MAXN = 16
) (
    input  logic                    clk,
    input  logic                    rst_n,
    input  logic                    start,
    input  logic [AW-1:0]           base,
    input  logic [4:0]              rows,
    input  logic [4:0]              cols,
    input  logic [MAXN-1:0][7:0]    x_vec,
    output logic [AW-1:0]           rd_addr,
    input  logic [7:0]              rd_data,
    output logic                    row_valid,
    output logic [3:0]              row_idx,
    output logic signed [31:0]      row_acc,
    output logic                    done
);

  logic            issuing_q;
  logic [4:0]      r_q, c_q, rows_q, cols_q;
  logic [AW-1:0]   addr_q;
  // Read-data pipeline stage (aligned with rd_data).
  logic            p_valid_q, p_row_end_q, p_last_q;
  logic [3:0]      p_col_q, p_row_q;
  (* hwgov_class = "activation" *) logic signed [31:0] acc_q;
  logic            row_valid_q, done_q;
  logic [3:0]      row_idx_q;
  (* hwgov_class = "activation" *) logic signed [31:0] row_acc_q;

  logic signed [15:0] product;
  logic signed [31:0] acc_next;
  assign product  = $signed(rd_data) * $signed(x_vec[p_col_q]);
  assign acc_next = acc_q + $signed({{16{product[15]}}, product});
  assign rd_addr  = addr_q;

  logic col_end, row_end;
  assign col_end = (c_q == cols_q - 5'd1);
  assign row_end = (r_q == rows_q - 5'd1);

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      issuing_q   <= 1'b0;
      r_q         <= '0;
      c_q         <= '0;
      rows_q      <= '0;
      cols_q      <= '0;
      addr_q      <= '0;
      p_valid_q   <= 1'b0;
      p_row_end_q <= 1'b0;
      p_last_q    <= 1'b0;
      p_col_q     <= '0;
      p_row_q     <= '0;
      acc_q       <= '0;
      row_valid_q <= 1'b0;
      done_q      <= 1'b0;
      row_idx_q   <= '0;
      row_acc_q   <= '0;
    end else begin
      row_valid_q <= 1'b0;
      done_q      <= 1'b0;
      if (start) begin
        issuing_q <= (rows != 5'd0) && (cols != 5'd0);
        r_q       <= '0;
        c_q       <= '0;
        rows_q    <= rows;
        cols_q    <= cols;
        addr_q    <= base;
        p_valid_q <= 1'b0;
        acc_q     <= '0;
      end else begin
        // Accumulate stage (weight byte for the previously issued address is on rd_data).
        if (p_valid_q) begin
          if (p_row_end_q) begin
            row_valid_q <= 1'b1;
            row_idx_q   <= p_row_q;
            row_acc_q   <= acc_next;
            acc_q       <= '0;
          end else begin
            acc_q <= acc_next;
          end
          if (p_last_q) done_q <= 1'b1;
        end
        // Issue stage.
        p_valid_q <= issuing_q;
        if (issuing_q) begin
          p_col_q     <= c_q[3:0];
          p_row_q     <= r_q[3:0];
          p_row_end_q <= col_end;
          p_last_q    <= col_end && row_end;
          // Never step past the final element: the read address stays inside the weight image.
          if (!(col_end && row_end)) addr_q <= addr_q + 1'b1;
          if (col_end) begin
            c_q <= '0;
            r_q <= r_q + 5'd1;
            if (row_end) issuing_q <= 1'b0;
          end else begin
            c_q <= c_q + 5'd1;
          end
        end
      end
    end
  end

  assign row_valid = row_valid_q;
  assign row_idx   = row_idx_q;
  assign row_acc   = row_acc_q;
  assign done      = done_q;

endmodule
