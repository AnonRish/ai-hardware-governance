// SPDX-License-Identifier: Apache-2.0
// fp32_from_int - p * 2^scale as binary32, for a signed 16-bit p and a signed 6-bit scale (ARCHITECTURE.md §19).
// Exact (|p| <= 2^15 fits the 24-bit significand); bit-exact with hwgov.verif.fp32.from_int. An exponent below
// the normal range flushes to +0, above it saturates (both unreachable for the tile's 8-bit products).
module fp32_from_int (
    input  logic signed [15:0] p,
    input  logic signed [5:0]  scale,
    output logic [31:0]        y
);

  logic        neg;
  logic [15:0] mag;
  logic [3:0]  msb;
  assign neg = p[15];
  assign mag = neg ? $unsigned(-p) : $unsigned(p);
  always_comb begin
    msb = 4'd0;  // the highest set bit wins (last assignment)
    for (int unsigned i = 0; i < 16; i++) begin
      if (mag[i]) msb = 4'(i);
    end
  end

  // The significand left-aligned to bit 23; the hidden bit falls off the 23-bit fraction.
  logic signed [9:0] exp;
  logic [22:0]       frac;
  logic [7:0]        exp_field;
  assign exp       = 10'sd127 + $signed({6'd0, msb}) + 10'(scale);
  assign frac      = {7'd0, mag} << (5'd23 - {1'b0, msb});
  assign exp_field = exp[7:0];
  assign y = ((mag == 16'd0) || (exp <= 10'sd0)) ? 32'd0 :
             (exp > 10'sd254)                    ? {neg, 8'd254, 23'h7F_FFFF} :
                                                   {neg, exp_field, frac};

endmodule
