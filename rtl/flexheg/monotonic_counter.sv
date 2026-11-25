// SPDX-License-Identifier: Apache-2.0
// monotonic_counter — OTP-fuse thermometer counter for firmware/policy anti-rollback (MIRI p. 70:
// "Once a firmware update has been applied, previous firmware versions cannot be used").
//
// N one-time-programmable fuses hold a thermometer code: the counter value is the number of burned
// fuses. A presented version v is ACCEPTED iff counter <= v <= N, after which fuses are burned up to
// v; a version below the counter is REJECTED. Fuses only ever go 0 -> 1, and (being non-volatile)
// they are NOT cleared by rst_n: the fuse array is modelled as registers without reset, loaded from
// the sensed physical fuses by `fuse_sense` at power-up. A malformed sensed code is normalized
// upward (any burned fuse implies all lower ones), so a fault can only ever raise the counter.
module monotonic_counter #(
    parameter int unsigned N  = 32,
    parameter int unsigned VW = $clog2(N + 1)
) (
    input  logic          clk,
    input  logic          rst_n,
    input  logic          fuse_sense,
    input  logic [N-1:0]  fuse_init,
    input  logic          req_valid,
    input  logic [VW-1:0] req_version,
    output logic          accept,
    output logic          reject,
    output logic [VW-1:0] counter,
    output logic [N-1:0]  fuses
);

  localparam int unsigned   N_I   = N;
  localparam logic [VW-1:0] N_MAX = N_I[VW-1:0];

  // Highest burned position + 1 of a fuse vector (== number of ones for a thermometer code).
  function automatic logic [VW-1:0] count_of(input logic [N-1:0] f);
    logic [VW-1:0] pos;
    pos      = '0;
    count_of = '0;
    for (int unsigned i = 0; i < N; i++) begin
      pos = pos + 1'b1;
      if (f[i]) count_of = pos;
    end
  endfunction

  // Thermometer mask with the low `v` bits set.
  function automatic logic [N-1:0] therm(input logic [VW-1:0] v);
    logic [VW-1:0] pos;
    pos = '0;
    for (int unsigned i = 0; i < N; i++) begin
      therm[i] = (pos < v);
      pos      = pos + 1'b1;
    end
  endfunction

  logic [N-1:0]  fuse_q;   // no reset: non-volatile
  logic          accept_q, reject_q;
  logic [VW-1:0] count;
  logic          grant;
  logic          burn;     // fuses are written only for a grant outside the functional reset

  assign count = count_of(fuse_q);
  assign grant = req_valid && (req_version >= count) && (req_version <= N_MAX);
  assign burn  = rst_n && grant;

  // rst_n reaches this register only through `burn` (a write enable): the array itself has no reset.
  always_ff @(posedge clk) begin
    if (fuse_sense) begin
      fuse_q <= therm(count_of(fuse_init));
    end else if (burn) begin
      fuse_q <= fuse_q | therm(req_version);  // burns only: 0 -> 1
    end
  end

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      accept_q <= 1'b0;
      reject_q <= 1'b0;
    end else begin
      accept_q <= grant;
      reject_q <= req_valid && !grant;
    end
  end

  assign accept  = accept_q;
  assign reject  = reject_q;
  assign counter = count;
  assign fuses   = fuse_q;

`ifdef FORMAL
  logic f_past_valid = 1'b0;
  always_ff @(posedge clk) f_past_valid <= 1'b1;
  initial assume (!rst_n);
  initial assume (fuse_sense);  // power-up sense of the physical fuse array
  // Physically consistent sensing: a later re-sense never shows fewer burned fuses than are burned
  // right now (fuses do not heal).
  always_comb begin
    if (f_past_valid && fuse_sense) assume ((fuse_init & fuse_q) == fuse_q);
  end

  always_comb begin
    if (f_past_valid) begin
      // The stored array is always a well-formed thermometer code.
      for (int unsigned i = 0; i + 1 < N; i++) begin
        if (fuse_q[i + 1]) assert (fuse_q[i]);
      end
    end
    cover (accept);
    cover (reject);
  end

  always_ff @(posedge clk) begin
    if (f_past_valid && $past(f_past_valid)) begin
      // Fuses never clear and the counter never decreases.
      assert ((fuse_q & $past(fuse_q)) == $past(fuse_q));
      assert (count >= $past(count));
      if (rst_n && $past(rst_n) && !$past(fuse_sense)) begin
        // A version below the counter is always rejected (anti-rollback).
        if ($past(req_valid) && ($past(req_version) < $past(count))) assert (reject && !accept);
        // An accepted version is never below the previous counter, and the counter reaches it.
        if (accept) assert (($past(req_version) >= $past(count)) && (count >= $past(req_version)));
      end
    end
  end
`endif

endmodule
