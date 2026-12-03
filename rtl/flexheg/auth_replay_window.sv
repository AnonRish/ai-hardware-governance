// SPDX-License-Identifier: Apache-2.0
// auth_replay_window — anti-replay store for Annex C authorization IDs.
//
// FLI Annex C.1/C.2 (pp. 25-26): "The identification number of each cryptographic signature will be securely
// stored in the chip once it has received a new authorization"; commentary (2) (p. 74): the ID lets "the chip
// check that the authorization has not been used before".
//
// Bounded sliding window (IPsec-style): the highest accepted ID `hwm` and a W-bit bitmap of the W IDs ending
// at hwm (bit i = ID hwm - i was accepted). An ID is fresh iff it is non-zero and either above hwm, or inside
// the window and not yet marked. IDs more than W-1 below hwm are always refused. Storage is constant (64 + W
// bits) yet out-of-order delivery within the window is tolerated.
//
// After every reset of the gate the firmware restores its persisted high-water mark through floor_we: every
// ID <= floor is then treated as used. The floor can only raise hwm, so a floor load can never make an already
// accepted ID fresh again. The formal block proves non-replay both within one reset epoch and across any
// number of resets, given that each epoch starts with a floor at least the highest ID ever accepted (the
// guarantee processor's persisted state; Gate 3 audit finding 2).
module auth_replay_window #(
    parameter int unsigned W = 64  // window size: a power of two, 2..64
) (
    input  logic        clk,
    input  logic        rst_n,
    input  logic        floor_we,
    input  logic [63:0] floor_id,
    input  logic [63:0] check_id,
    output logic        fresh,
    input  logic        commit,    // record check_id as used; ignored unless fresh
    output logic [63:0] hwm
);

  localparam int unsigned   IW      = $clog2(W);
  localparam logic [63:0]   W64     = 64'(W);
  localparam logic [W-1:0]  ONE_HOT = {{(W - 1) {1'b0}}, 1'b1};

  logic [63:0]  hwm_q;
  logic [W-1:0] seen_q;
  logic         above, in_window;
  logic [63:0]  diff_below, diff_above;
  logic [IW-1:0] below_idx, above_sh;

  assign above      = check_id > hwm_q;
  assign diff_below = hwm_q - check_id;   // meaningful when !above
  assign diff_above = check_id - hwm_q;   // meaningful when above
  assign in_window  = !above && (diff_below < W64);
  assign below_idx  = diff_below[IW-1:0];
  assign above_sh   = diff_above[IW-1:0];
  assign fresh      = (check_id != 64'd0) && (above || (in_window && !seen_q[below_idx]));

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      hwm_q  <= '0;
      seen_q <= '0;
    end else if (floor_we) begin
      if (floor_id > hwm_q) begin
        hwm_q  <= floor_id;
        seen_q <= '1;
      end
    end else if (commit && fresh) begin
      if (above) begin
        hwm_q  <= check_id;
        seen_q <= (diff_above >= W64) ? ONE_HOT : ((seen_q << above_sh) | ONE_HOT);
      end else begin
        seen_q[below_idx] <= 1'b1;
      end
    end
  end

  assign hwm = hwm_q;

`ifdef FORMAL
  // Non-replay (property (c), GATE.Gc): pick any ID with anyconst; once it has been committed it is never fresh
  // again until the next reset, so it can never be committed (accepted) twice. The two invariants below
  // make the property inductive: a committed ID is <= hwm and is either marked or out of the window.
  (* anyconst *) logic [63:0] f_id;
  logic f_used = 1'b0;
  logic [63:0] f_dist;
  assign f_dist = hwm_q - f_id;

  always_ff @(posedge clk) begin
    if (!rst_n) f_used <= 1'b0;
    else if (!floor_we && commit && fresh && (check_id == f_id)) f_used <= 1'b1;
  end

  always_comb begin
    if (rst_n && f_used) begin
      assert (f_id != 64'd0);
      assert (f_id <= hwm_q);
      assert ((f_dist >= W64) || seen_q[f_dist[IW-1:0]]);
      // The ID is not fresh, so a second acceptance is impossible.
      if (check_id == f_id) assert (!fresh);
    end
    // ID 0 is never valid.
    if (check_id == 64'd0) assert (!fresh);
    // The bitmap always marks hwm itself once anything was accepted.
    if (rst_n && hwm_q != 64'd0) assert (seen_q[0]);
  end

  // Across resets. f_used_ever / f_nv are never reset: whether f_id was ever accepted, and the highest ID
  // ever accepted (what the guarantee processor's rollback-protected store holds). f_floor_ok: in this reset
  // epoch, a floor >= f_nv was loaded before anything was committed (GATE.A3, the firmware's restore contract).
  logic        f_used_ever = 1'b0;
  logic [63:0] f_nv = '0;
  logic        f_epoch_commit, f_floor_ok;
  always_ff @(posedge clk) begin
    if (rst_n && !floor_we && commit && fresh) begin
      if (check_id == f_id) f_used_ever <= 1'b1;
      if (check_id > f_nv) f_nv <= check_id;
    end
  end
  always_ff @(posedge clk) begin
    if (!rst_n) begin
      f_epoch_commit <= 1'b0;
      f_floor_ok     <= 1'b0;
    end else if (floor_we) begin
      if (!f_epoch_commit && floor_id >= f_nv) f_floor_ok <= 1'b1;
    end else if (commit && fresh) begin
      f_epoch_commit <= 1'b1;
    end
  end

  always_comb begin
    if (f_used_ever) assert (f_id != 64'd0 && f_id <= f_nv);
    if (rst_n && f_used_ever && f_floor_ok) begin
      assert (f_id <= hwm_q);
      assert ((f_dist >= W64) || seen_q[f_dist[IW-1:0]]);
      // Property (c) across resets: an ID accepted in any earlier epoch is never fresh again.
      if (check_id == f_id) assert (!fresh);
    end
    // Before the first commit of an epoch, hwm can only come from a floor load, which marks the whole window.
    if (rst_n && !f_epoch_commit && hwm_q != 64'd0) assert (seen_q == '1);
  end
`endif

endmodule
