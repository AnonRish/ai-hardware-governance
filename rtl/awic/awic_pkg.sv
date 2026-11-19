// SPDX-License-Identifier: Apache-2.0
// awic_pkg — constants shared by the AWIC RTL, the HWIC top and the Python golden model.
package awic_pkg;

  // Operations of a W-inference-only machine (HP fn. 16) shared by every inference-only top: run
  // inference on an authorized prompt, erase the tape. (LOAD_WEIGHTS exists only on loadable-weight
  // chips and lives in awic_load_pkg.) Every other opcode is rejected.
  localparam logic [3:0] OP_RUN   = 4'h2;
  localparam logic [3:0] OP_ERASE = 4'h3;

  // Batch-authorization MAC domain separator "AWB1".
  localparam logic [31:0] BATCH_MAGIC = 32'h41574231;

  // Fixed-point contract (ARCHITECTURE.md §4.2).
  localparam logic signed [31:0] PROJ_ROUND = 32'sd32;  // 2^(PROJ_SHIFT-1)
  localparam int unsigned        PROJ_SHIFT = 6;
  localparam int unsigned        SCORE_SHIFT = 5;
  localparam logic signed [31:0] EXP_CLIP = 32'sd9;
  localparam logic signed [39:0] AV_ROUND = 40'sd32768;

  // int8 helpers ----------------------------------------------------------------------------------
  function automatic logic [7:0] clamp8(input logic signed [31:0] v);
    if (v > 32'sd127) begin
      clamp8 = 8'h7f;
    end else if (v < -32'sd128) begin
      clamp8 = 8'h80;
    end else begin
      clamp8 = v[7:0];
    end
  endfunction

  // Round-half-up requantization of a projection accumulator: clamp8((acc + 32) >>> 6).
  function automatic logic [7:0] rq_proj(input logic signed [31:0] acc);
    logic signed [31:0] shifted;
    shifted = (acc + PROJ_ROUND) >>> PROJ_SHIFT;
    rq_proj = clamp8(shifted);
  endfunction

  // Saturating int8 addition.
  function automatic logic [7:0] sat_add8(input logic [7:0] a, input logic [7:0] b);
    logic signed [8:0] s;
    s = $signed({a[7], a}) + $signed({b[7], b});
    if (s > 9'sd127) begin
      sat_add8 = 8'h7f;
    end else if (s < -9'sd128) begin
      sat_add8 = 8'h80;
    end else begin
      sat_add8 = s[7:0];
    end
  endfunction

  function automatic logic [7:0] relu8(input logic [7:0] v);
    relu8 = v[7] ? 8'h00 : v;
  endfunction

endpackage
