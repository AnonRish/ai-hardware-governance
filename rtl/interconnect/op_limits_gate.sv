// SPDX-License-Identifier: Apache-2.0
// op_limits_gate — MIRI26 Art. VII.4 dynamic operational limits and Art. VII.3 Mandatory Power-Off State.
//
// VII.4 lets the Coalition Technical Body restrict (b) the FLOP/s or memory-bandwidth rate at which chips
// operate and (c) the numerical precision of chip operations; (a) inter-chip bandwidth/latency is enforced by
// pod_rate_limiter. VII.3: where verification is insufficient, AI hardware "must be powered off, and its
// non-operation continually verified". MIRI26 gives no numbers: every limit is configuration, clamped to the
// ceilings synthesized into this instance.
//
// Every operation is offered as a descriptor {precision code, FLOPs, memory bytes} and in the same cycle is
//   GRANTED  — precision allowed and both token buckets cover it (both are debited),
//   STALLED  — allowed but not enough tokens yet (back-pressure),
//   REJECTED — precision not allowed, can never fit a bucket, not configured, or powered off.
//
// * Fail-closed configuration: nothing is granted, and power_enable stays low, until the guarantee processor
//   commits a configuration (cfg_valid); rates and bursts are clamped to CAP_*; the configuration is frozen
//   until reset.
// * Buckets count 2^-FRAC units; refilled every cycle by the configured rate, saturating at the burst.
// * power_off_req (fail-safe, may be raised by anyone on the in-enclosure bus) enters PO_OFF at the next edge:
//   power_enable drops (to the board's power sequencer), no operation is ever granted, attempted operations
//   are counted in violation_count, and off_cycles counts the verified non-operation time. PO_OFF is left only
//   by resume_req, which the guarantee processor raises after verifying a signed CTB resume order (bound to
//   this facility and fresh); buckets restart empty.
// * The power-off order itself is held in an always-on (battery-backed) latch reset only by aon_rst_n: a
//   functional reset cannot lift it — after a reset the gate returns to PO_OFF until an authenticated resume
//   (Gate 3 audit finding 9).
module op_limits_gate #(
    parameter int unsigned   FRAC       = 8,
    parameter int unsigned   TW         = 48,
    parameter logic [31:0]   CAP_FRATE  = 32'd1048576,     // FLOP tokens per cycle (2^-FRAC units): 4096 FLOP/cycle
    parameter logic [31:0]   CAP_MRATE  = 32'd524288,      // byte tokens per cycle: 2048 B/cycle
    parameter logic [TW-1:0] CAP_FBURST = 48'd268435456,   // 1M FLOP
    parameter logic [TW-1:0] CAP_MBURST = 48'd134217728    // 512 KiB
) (
    input  logic          clk,
    input  logic          rst_n,
    input  logic          aon_rst_n,  // always-on domain (power-off latch): battery-connection reset only
    // Configuration from the guarantee processor (once per reset)
    input  logic          cfg_valid,
    input  logic [7:0]    cfg_prec_mask,
    input  logic [31:0]   cfg_flop_rate,
    input  logic [TW-1:0] cfg_flop_burst,
    input  logic [31:0]   cfg_mem_rate,
    input  logic [TW-1:0] cfg_mem_burst,
    // Mandatory power-off / authenticated resume
    input  logic          power_off_req,
    input  logic          resume_req,
    // Operation descriptor
    input  logic          op_valid,
    input  logic [2:0]    op_prec,
    input  logic [15:0]   op_flops,
    input  logic [15:0]   op_bytes,
    output logic          op_grant,
    output logic          op_stall,
    output logic          op_reject,
    // Status
    output logic          power_enable,
    output logic          configured,
    output logic          powered_off,
    output logic [31:0]   violation_count,
    output logic [63:0]   off_cycles,
    output logic [TW-1:0] flop_tokens,
    output logic [TW-1:0] mem_tokens
);

  typedef enum logic [1:0] {
    PO_UNCONF = 2'd0,
    PO_RUN    = 2'd1,
    PO_OFF    = 2'd2
  } po_state_t;

  localparam logic [TW-1:0] ZERO_T = '0;

  po_state_t     state_q;
  logic          off_latch_q;  // always-on: a Mandatory Power-Off order is in force
  logic          cfg_q;
  logic [7:0]    mask_q;
  logic [31:0]   frate_q, mrate_q;
  logic [TW-1:0] fburst_q, mburst_q, ftok_q, mtok_q;
  logic [31:0]   viol_q;
  logic [63:0]   off_q;

  function automatic logic [TW-1:0] bucket_next(input logic [TW-1:0] tok, input logic [TW-1:0] spend,
                                                input logic [31:0] rate, input logic [TW-1:0] burst);
    logic [TW:0] sum;
    sum = {1'b0, tok - spend} + {{(TW + 1 - 32) {1'b0}}, rate};
    bucket_next = (sum > {1'b0, burst}) ? burst : sum[TW-1:0];
  endfunction

  logic [TW-1:0] flops_fx, bytes_fx;
  logic          prec_ok, fits, enough;
  assign flops_fx = {{(TW - 16 - FRAC) {1'b0}}, op_flops, {FRAC{1'b0}}};
  assign bytes_fx = {{(TW - 16 - FRAC) {1'b0}}, op_bytes, {FRAC{1'b0}}};
  assign prec_ok  = mask_q[op_prec];
  assign fits     = (flops_fx <= fburst_q) && (bytes_fx <= mburst_q);
  assign enough   = (ftok_q >= flops_fx) && (mtok_q >= bytes_fx);

  assign op_grant  = op_valid && (state_q == PO_RUN) && prec_ok && fits && enough;
  assign op_stall  = op_valid && (state_q == PO_RUN) && prec_ok && fits && !enough;
  assign op_reject = op_valid && !op_grant && !op_stall;

  // The order latch: set by a power-off request in any cycle (also during a functional reset), cleared only
  // by the guarantee processor's authenticated resume.
  always_ff @(posedge clk or negedge aon_rst_n) begin
    if (!aon_rst_n) off_latch_q <= 1'b0;
    else if (power_off_req) off_latch_q <= 1'b1;
    else if (resume_req) off_latch_q <= 1'b0;
  end

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      state_q  <= PO_UNCONF;
      cfg_q    <= 1'b0;
      mask_q   <= '0;
      frate_q  <= '0;
      mrate_q  <= '0;
      fburst_q <= '0;
      mburst_q <= '0;
      ftok_q   <= '0;
      mtok_q   <= '0;
      viol_q   <= '0;
      off_q    <= '0;
    end else begin
      if (state_q == PO_OFF) begin
        if (op_valid && viol_q != 32'hFFFF_FFFF) viol_q <= viol_q + 32'd1;
        if (off_q != 64'hFFFF_FFFF_FFFF_FFFF) off_q <= off_q + 64'd1;
      end
      if (power_off_req || (off_latch_q && !resume_req)) begin
        // A new order, or one still in force (e.g. right after a functional reset).
        state_q <= PO_OFF;
        ftok_q  <= ZERO_T;
        mtok_q  <= ZERO_T;
      end else begin
        case (state_q)
          PO_UNCONF: begin
            if (cfg_valid && !cfg_q) begin
              cfg_q    <= 1'b1;
              mask_q   <= cfg_prec_mask;
              frate_q  <= (cfg_flop_rate > CAP_FRATE) ? CAP_FRATE : cfg_flop_rate;
              mrate_q  <= (cfg_mem_rate > CAP_MRATE) ? CAP_MRATE : cfg_mem_rate;
              fburst_q <= (cfg_flop_burst > CAP_FBURST) ? CAP_FBURST : cfg_flop_burst;
              mburst_q <= (cfg_mem_burst > CAP_MBURST) ? CAP_MBURST : cfg_mem_burst;
              state_q  <= PO_RUN;
            end
          end
          PO_RUN: begin
            ftok_q <= bucket_next(ftok_q, op_grant ? flops_fx : ZERO_T, frate_q, fburst_q);
            mtok_q <= bucket_next(mtok_q, op_grant ? bytes_fx : ZERO_T, mrate_q, mburst_q);
          end
          PO_OFF: begin
            if (resume_req) state_q <= cfg_q ? PO_RUN : PO_UNCONF;
          end
          default: state_q <= PO_OFF;
        endcase
      end
    end
  end

  assign power_enable    = (state_q == PO_RUN) && !off_latch_q;  // configured and not ordered off
  assign configured      = cfg_q;
  assign powered_off     = (state_q == PO_OFF) || off_latch_q;
  assign violation_count = viol_q;
  assign off_cycles      = off_q;
  assign flop_tokens     = ftok_q;
  assign mem_tokens      = mtok_q;

`ifdef FORMAL
  logic f_past_valid = 1'b0;
  always_ff @(posedge clk) f_past_valid <= 1'b1;
  initial assume (!rst_n);
  // The always-on domain is reset once (battery connection, first cycle) and never again; rst_n is free.
  initial assume (!aon_rst_n);
  always_comb if (f_past_valid) assume (aon_rst_n);

  // A functional reset observed while a power-off order was in force (for the cover below).
  logic f_reset_while_off = 1'b0;
  always_ff @(posedge clk) if (aon_rst_n && !rst_n && off_latch_q) f_reset_while_off <= 1'b1;

  always_comb begin
    if (rst_n) begin
      assert (state_q != 2'd3);
`ifndef OP_LIMITS_RATE_OBSERVER
      // (Proved in the `prove` task; left out of `prove_rate`, which needs none of them, to keep its
      // induction step tractable.) The order latch and the state agree: PO_OFF only under an order, never
      // running under one; power only when configured and running (fail-closed before configuration).
      if (state_q == PO_OFF) assert (off_latch_q);
      if (off_latch_q) assert (state_q != PO_RUN && !power_enable && !op_grant);
      if (power_enable) assert (state_q == PO_RUN && cfg_q);
`endif
      assert (ftok_q <= fburst_q && mtok_q <= mburst_q);
      if (cfg_q) assert (frate_q <= CAP_FRATE && mrate_q <= CAP_MRATE && fburst_q <= CAP_FBURST &&
                         mburst_q <= CAP_MBURST);
      else assert (state_q != PO_RUN && frate_q == '0 && mrate_q == '0 && mask_q == '0 &&
                   fburst_q == ZERO_T && mburst_q == ZERO_T);
      if (state_q != PO_RUN) assert (ftok_q == ZERO_T && mtok_q == ZERO_T);
      // Grants only while running, at an allowed precision, with sufficient tokens in both buckets.
      if (op_grant) assert (state_q == PO_RUN && cfg_q && mask_q[op_prec] && ftok_q >= flops_fx && mtok_q >= bytes_fx);
      // VII.3: powered off means no power and no operation, ever.
      if (state_q == PO_OFF) assert (!power_enable && !op_grant);
      assert (op_grant + op_stall + op_reject == {1'b0, op_valid});
    end
  end

  always_ff @(posedge clk) begin
`ifndef OP_LIMITS_RATE_OBSERVER
    if (f_past_valid && $past(aon_rst_n)) begin
      // VII.3 across functional resets: an order latches in any cycle (even during reset) and is lifted only
      // by an authenticated resume.
      if ($past(power_off_req)) assert (off_latch_q);
      if ($past(off_latch_q) && !$past(resume_req)) assert (off_latch_q);
    end
`endif
    if (f_past_valid && rst_n && $past(rst_n)) begin
      // The power-off state is entered only under an order and left only by an authenticated resume.
      if (state_q == PO_OFF && $past(state_q) != PO_OFF) assert ($past(power_off_req) || $past(off_latch_q));
      if (state_q != PO_OFF && $past(state_q) == PO_OFF) assert ($past(resume_req) && !$past(power_off_req));
      if ($past(power_off_req)) assert (state_q == PO_OFF);
      // Configuration frozen once committed.
      if ($past(cfg_q)) begin
        assert (cfg_q && mask_q == $past(mask_q) && frate_q == $past(frate_q) && mrate_q == $past(mrate_q));
        assert (fburst_q == $past(fburst_q) && mburst_q == $past(mburst_q));
      end
      if (off_q != $past(off_q)) assert ($past(state_q) == PO_OFF);
      if (viol_q != $past(viol_q)) assert ($past(state_q) == PO_OFF && $past(op_valid));
    end
  end

`ifdef OP_LIMITS_RATE_OBSERVER
  // FLOP-rate conformance observer: from any solver-chosen start while running, FLOPs granted plus the
  // bucket level never exceed the burst plus the configured rate accrued since the start. (Proven in the
  // `prove_rate` task at reduced token widths: at production widths z3 does not finish the induction step.)
  localparam int unsigned   FW     = TW + 16;
  localparam logic [FW-1:0] F_ZERO = '0;
  (* anyseq *) logic f_restart;
  logic          f_obs = 1'b0;
  logic [FW-1:0] f_bud = '0, f_adm = '0;
  logic [FW:0]   f_bud_n;
  assign f_bud_n = {1'b0, f_bud} + {{(FW + 1 - 32) {1'b0}}, frate_q};
  always_ff @(posedge clk) begin
    if (f_restart && state_q == PO_RUN) begin
      f_obs <= rst_n;
      f_bud <= {16'd0, fburst_q};
      f_adm <= F_ZERO;
    end else begin
      f_obs <= f_obs && rst_n && (state_q == PO_RUN) && !power_off_req && !f_bud_n[FW];
      f_bud <= f_bud_n[FW-1:0];
      f_adm <= f_adm + (op_grant ? {16'd0, flops_fx} : F_ZERO);
    end
  end
  always_comb begin
    if (f_obs && rst_n && state_q == PO_RUN) begin
      assert (f_adm <= f_bud && {16'd0, ftok_q} <= f_bud - f_adm);
    end
  end
`endif

  always_comb begin
    if (rst_n) begin
      cover (op_grant);
      cover (op_stall);
      cover (op_reject && state_q == PO_RUN && !mask_q[op_prec]);
      cover (state_q == PO_OFF && op_valid);
      cover (viol_q == 32'd2);
      cover (state_q == PO_OFF && f_reset_while_off);  // a functional reset did not lift the order
    end
  end
  always_ff @(posedge clk) begin
    if (f_past_valid && rst_n && $past(rst_n)) cover ($past(state_q) == PO_OFF && state_q == PO_RUN);
  end
`endif

endmodule
