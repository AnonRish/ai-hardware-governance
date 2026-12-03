// SPDX-License-Identifier: Apache-2.0
// fp32_add - combinational binary32 adder for normal numbers and zero (ARCHITECTURE.md §19).
//
// A zero exponent field reads as zero (subnormal inputs flush to zero); the sum is rounded to nearest, ties to
// even, exactly as IEEE 754 for every normal result; a result below the normal range flushes to +0, one above it
// saturates to the largest finite value of its sign; an exact cancellation gives +0. Bit-exact with
// hwgov.verif.fp32.add (which is checked against exact rational rounding and numpy float32).
// Datapath: order the operands by magnitude, align the smaller significand with guard / round / sticky bits,
// add or subtract, normalise (one right shift after a carry, a left shift by the leading-zero count after a
// cancellation), round, pack.
// The output of every datapath step is a kept net ((* keep *)): synthesis may restructure each step but not
// merge steps, so the RTL-versus-netlist equivalence check pairs the steps by name and proves one comparator,
// shifter, adder or leading-zero count at a time (ARCHITECTURE.md §20.1). Keeping a net does not change the
// function.
module fp32_add (
    input  logic [31:0] a,
    input  logic [31:0] b,
    output logic [31:0] y
);

  logic        sa, sb;
  logic [7:0]  ea, eb;
  logic [23:0] ma, mb;
  assign sa = (a[30:23] != 8'd0) && a[31];
  assign sb = (b[30:23] != 8'd0) && b[31];
  assign ea = a[30:23];
  assign eb = b[30:23];
  assign ma = (ea != 8'd0) ? {1'b1, a[22:0]} : 24'd0;
  assign mb = (eb != 8'd0) ? {1'b1, b[22:0]} : 24'd0;

  // Order by magnitude: {exponent, significand} compares magnitudes of normal numbers.
  (* keep *) logic        swap, s_big, s_small;
  (* keep *) logic [7:0]  e_big, e_small;
  (* keep *) logic [23:0] m_big, m_small;
  assign swap    = {eb, mb} > {ea, ma};
  assign s_big   = swap ? sb : sa;
  assign s_small = swap ? sa : sb;
  assign e_big   = swap ? eb : ea;
  assign e_small = swap ? ea : eb;
  assign m_big   = swap ? mb : ma;
  assign m_small = swap ? ma : mb;

  // Align: 27-bit significands (24 + guard, round, sticky).
  (* keep *) logic [7:0]  d;
  logic [26:0] big_x, small_x;
  (* keep *) logic [26:0] small_al;
  (* keep *) logic        sticky;
  assign d       = e_big - e_small;
  assign big_x   = {m_big, 3'b000};
  assign small_x = {m_small, 3'b000};
  assign small_al = (d >= 8'd27) ? 27'd0 : (small_x >> d);
  assign sticky   = (d >= 8'd27) ? (m_small != 24'd0) : ((small_x & ((27'd1 << d) - 27'd1)) != 27'd0);

  // Add / subtract and normalise.
  (* keep *) logic [27:0]       sum;
  (* keep *) logic [26:0]       norm, diff, small_st;
  (* keep *) logic signed [9:0] exp_n;
  (* keep *) logic              is_zero;
  (* keep *) logic [4:0]        lz;
  assign small_st = small_al | {26'd0, sticky};
  assign sum      = {1'b0, big_x} + {1'b0, small_st};
  assign diff     = big_x - small_st;
  always_comb begin
    lz = 5'd0;  // leading zeros of diff: the highest set bit wins (last assignment)
    for (int unsigned i = 0; i < 27; i++) begin
      if (diff[i]) lz = 5'(26 - i);
    end
  end
  logic              same_sign, carry;
  logic [26:0]       sum_norm;
  logic signed [9:0] e_big_s;
  assign same_sign = (s_big == s_small);
  assign carry     = sum[27];
  assign sum_norm  = carry ? (sum[27:1] | {26'd0, sum[0]}) : sum[26:0];
  assign e_big_s   = $signed({2'b00, e_big});
  assign norm      = same_sign ? sum_norm : (diff << lz);
  assign exp_n     = same_sign ? (carry ? e_big_s + 10'sd1 : e_big_s) : (e_big_s - $signed({5'd0, lz}));
  assign is_zero   = (m_big == 24'd0) || (!same_sign && (diff == 27'd0));

  // Round to nearest, ties to even.
  logic [23:0]       mant;
  (* keep *) logic [24:0]       mant_r;
  logic              up;
  (* keep *) logic signed [9:0] exp_r;
  assign mant   = norm[26:3];
  assign up     = norm[2] && ((norm[1:0] != 2'b00) || mant[0]);
  assign mant_r = {1'b0, mant} + {24'd0, up};
  assign exp_r  = mant_r[24] ? exp_n + 10'sd1 : exp_n;

  logic [22:0] frac;
  logic [7:0]  exp_field;
  assign frac      = mant_r[24] ? mant_r[23:1] : mant_r[22:0];
  assign exp_field = exp_r[7:0];
  assign y = (is_zero || (exp_r <= 10'sd0)) ? 32'd0 :
             (exp_r > 10'sd254)             ? {s_big, 8'd254, 23'h7F_FFFF} :
                                              {s_big, exp_field, frac};

endmodule
