// SPDX-License-Identifier: Apache-2.0
// pod_rate_limiter — inter-pod interconnect shaper for verified-inference deployments.
//
// Sources: MIRI pp. 93, 121, 124-129 (bandwidth limits on links leaving an inference pod; asymmetric
// prefill/decode caps; periodic authenticated high-bandwidth windows; one-directional pipeline links);
// A40 pp. 9-10; HP §3.3.3.
//
// One instance sits on a pod's external link with two ports: A->B (egress) and B->A (ingress). A packet
// is offered as a descriptor (valid + byte length) and in the same cycle it is
//   ACCEPTED  — enough tokens: the length is deducted from the bucket,
//   DROPPED   — it can never conform (unconfigured, malformed, longer than the bucket, closed direction),
//   STALLED   — neither: held upstream until enough tokens accrue (shaping by backpressure).
//
//  * Fail-closed configuration: after reset nothing passes until the guarantee processor commits a
//    configuration (cfg_valid). Rates are clamped to the synthesized ceilings CAP_* and the configuration
//    is frozen until the next reset.
//  * Token buckets in 2^-FRAC-byte units, depth BURST, refilled every cycle by the configured rate.
//  * Authenticated high-bandwidth window: a win_auth strobe (issued by the secure processor after it has
//    verified a signed WIN1 ticket) raises both rates to WIN_RATE for exactly WIN_CYCLES cycles. A new
//    window can start only WIN_SPACING cycles after the previous start; the spacing timer also restarts
//    at reset, so resetting the limiter cannot re-arm a window.
//  * Unidirectional pipeline mode (cfg_uni): the B->A (reverse / gradient) path is closed — every reverse
//    packet is dropped and raises the sticky reverse_alert. Install with A = the upstream pipeline stage.
//  * Sustained-demand alarm: if the number of stalled port-cycles within one EPOCH_CYCLES epoch reaches
//    DEMAND_LIMIT, the sticky demand_alert is raised (e.g. a training job trying to synchronise).
//
// Parameter defaults are the production profile for a 250 MHz clock (125 KB/s per direction, 400 Gb/s
// window for 60 s at most once per 48 h) and must equal
// hwgov.interconnect.limiter_model.LimiterParams.production(), which the test suite checks.
// Constraints: LW + FRAC < TW, BURST + max(CAP_*, WIN_RATE) < 2^TW, 1 <= WIN_CYCLES <= WIN_SPACING,
// EPOCH_CYCLES >= 1.
module pod_rate_limiter #(
    parameter int unsigned   LW           = 14,
    parameter int unsigned   FRAC         = 24,
    parameter int unsigned   TW           = 40,
    parameter int unsigned   RW           = 32,
    parameter int unsigned   CW           = 48,
    parameter logic [RW-1:0] CAP_A2B      = 32'd8388,
    parameter logic [RW-1:0] CAP_B2A      = 32'd8388,
    parameter logic [RW-1:0] WIN_RATE     = 32'd3355443200,
    parameter logic [TW-1:0] BURST        = 40'd274877906944,
    parameter logic [CW-1:0] WIN_CYCLES   = 48'd15000000000,
    parameter logic [CW-1:0] WIN_SPACING  = 48'd43200000000000,
    parameter logic [CW-1:0] EPOCH_CYCLES = 48'd250000000,
    parameter logic [CW-1:0] DEMAND_LIMIT = 48'd25000000
) (
    input  logic          clk,
    input  logic          rst_n,
    // Configuration from the guarantee processor (committed once per reset).
    input  logic          cfg_valid,
    input  logic [RW-1:0] cfg_rate_a2b,
    input  logic [RW-1:0] cfg_rate_b2a,
    input  logic          cfg_uni,
    // Authenticated maintenance-window strobe (ticket verified by the secure processor).
    input  logic          win_auth,
    // A->B (egress) port.
    input  logic          a2b_valid,
    input  logic [LW-1:0] a2b_len,
    output logic          a2b_accept,
    output logic          a2b_drop,
    // B->A (ingress) port.
    input  logic          b2a_valid,
    input  logic [LW-1:0] b2a_len,
    output logic          b2a_accept,
    output logic          b2a_drop,
    // Status and alarms (to the guarantee processor's telemetry / tamper log).
    output logic          configured,
    output logic          win_open,
    output logic          reverse_alert,
    output logic          demand_alert,
    output logic [TW-1:0] tokens_a2b,
    output logic [TW-1:0] tokens_b2a
);

  localparam logic [TW-1:0] ZERO_T = '0;
  localparam logic [CW-1:0] ONE_C  = {{(CW - 1) {1'b0}}, 1'b1};
  localparam logic [CW-1:0] EPOCH_LAST = EPOCH_CYCLES - ONE_C;

  // One bucket step: spend the admitted bytes, add the rate, saturate at the bucket depth.
  function automatic logic [TW-1:0] bucket_next(input logic [TW-1:0] tok, input logic [TW-1:0] spend,
                                                input logic [RW-1:0] rate);
    logic [TW:0] sum;
    sum = {1'b0, tok - spend} + {{(TW + 1 - RW) {1'b0}}, rate};
    bucket_next = (sum > {1'b0, BURST}) ? BURST : sum[TW-1:0];
  endfunction

  // ---------------------------------------------------------------------------------------------------
  // Configuration: fail-closed until committed, then frozen until reset.
  // ---------------------------------------------------------------------------------------------------
  logic          configured_q, uni_q;
  logic [RW-1:0] rate_a2b_q, rate_b2a_q;

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      configured_q <= 1'b0;
      uni_q        <= 1'b0;
      rate_a2b_q   <= '0;
      rate_b2a_q   <= '0;
    end else if (!configured_q && cfg_valid) begin
      configured_q <= 1'b1;
      uni_q        <= cfg_uni;
      rate_a2b_q   <= (cfg_rate_a2b > CAP_A2B) ? CAP_A2B : cfg_rate_a2b;
      rate_b2a_q   <= (cfg_rate_b2a > CAP_B2A) ? CAP_B2A : cfg_rate_b2a;
    end
  end

  // ---------------------------------------------------------------------------------------------------
  // Authenticated high-bandwidth window: bounded duration, minimum spacing between starts.
  // ---------------------------------------------------------------------------------------------------
  logic          win_q;
  logic [CW-1:0] win_left_q;  // cycles remaining while open (0 when closed)
  logic [CW-1:0] since_q;     // cycles since the last window start or reset, saturating at WIN_SPACING
  logic          win_start;

  assign win_start = configured_q && !win_q && win_auth && (since_q >= WIN_SPACING);

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      win_q      <= 1'b0;
      win_left_q <= '0;
      since_q    <= '0;
    end else if (win_start) begin
      win_q      <= 1'b1;
      win_left_q <= WIN_CYCLES;
      since_q    <= '0;
    end else begin
      if (win_q) begin
        win_left_q <= win_left_q - ONE_C;
        if (win_left_q == ONE_C) win_q <= 1'b0;
      end
      if (since_q < WIN_SPACING) since_q <= since_q + ONE_C;
    end
  end

  // ---------------------------------------------------------------------------------------------------
  // Admission.
  // ---------------------------------------------------------------------------------------------------
  logic [TW-1:0] tok_a2b_q, tok_b2a_q;
  logic [TW-1:0] len_a2b_fx, len_b2a_fx;
  logic          a2b_bad, b2a_bad, a2b_stall, b2a_stall;
  logic [RW-1:0] eff_a2b, eff_b2a;

  assign len_a2b_fx = {{(TW - LW - FRAC) {1'b0}}, a2b_len, {FRAC{1'b0}}};
  assign len_b2a_fx = {{(TW - LW - FRAC) {1'b0}}, b2a_len, {FRAC{1'b0}}};

  assign a2b_bad    = !configured_q || (a2b_len == '0) || (len_a2b_fx > BURST);
  assign b2a_bad    = !configured_q || uni_q || (b2a_len == '0) || (len_b2a_fx > BURST);

  assign a2b_accept = a2b_valid && !a2b_bad && (tok_a2b_q >= len_a2b_fx);
  assign b2a_accept = b2a_valid && !b2a_bad && (tok_b2a_q >= len_b2a_fx);
  assign a2b_drop   = a2b_valid && a2b_bad;
  assign b2a_drop   = b2a_valid && b2a_bad;
  assign a2b_stall  = a2b_valid && !a2b_bad && (tok_a2b_q < len_a2b_fx);
  assign b2a_stall  = b2a_valid && !b2a_bad && (tok_b2a_q < len_b2a_fx);

  assign eff_a2b    = win_q ? WIN_RATE : rate_a2b_q;
  assign eff_b2a    = win_q ? WIN_RATE : rate_b2a_q;

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      tok_a2b_q <= '0;
      tok_b2a_q <= '0;
    end else if (configured_q) begin
      tok_a2b_q <= bucket_next(tok_a2b_q, a2b_accept ? len_a2b_fx : ZERO_T, eff_a2b);
      tok_b2a_q <= bucket_next(tok_b2a_q, b2a_accept ? len_b2a_fx : ZERO_T, eff_b2a);
    end
  end

  // ---------------------------------------------------------------------------------------------------
  // Alarms: reverse traffic in unidirectional mode; sustained demand (stalled port-cycles per epoch).
  // ---------------------------------------------------------------------------------------------------
  logic          rev_alert_q, dem_alert_q;
  logic [CW-1:0] ep_q, stall_q;
  logic [CW:0]   stall_sum;

  assign stall_sum = {1'b0, stall_q} + {{(CW - 1) {1'b0}}, ({1'b0, a2b_stall} + {1'b0, b2a_stall})};

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      rev_alert_q <= 1'b0;
      dem_alert_q <= 1'b0;
      ep_q        <= '0;
      stall_q     <= '0;
    end else begin
      if (b2a_valid && configured_q && uni_q) rev_alert_q <= 1'b1;
      if (stall_sum >= {1'b0, DEMAND_LIMIT}) dem_alert_q <= 1'b1;
      if (ep_q == EPOCH_LAST) begin
        ep_q    <= '0;
        stall_q <= '0;
      end else begin
        ep_q    <= ep_q + ONE_C;
        stall_q <= stall_sum[CW] ? '1 : stall_sum[CW-1:0];
      end
    end
  end

  assign configured    = configured_q;
  assign win_open      = win_q;
  assign reverse_alert = rev_alert_q;
  assign demand_alert  = dem_alert_q;
  assign tokens_a2b    = tok_a2b_q;
  assign tokens_b2a    = tok_b2a_q;

`ifdef FORMAL
  logic f_past_valid = 1'b0;
  always_ff @(posedge clk) f_past_valid <= 1'b1;
  initial assume (!rst_n);

  // ---- state invariants (also the k-induction strengthening) ----
  always_comb begin
    assert (tok_a2b_q <= BURST);
    assert (tok_b2a_q <= BURST);
    assert (since_q <= WIN_SPACING);
    assert (ep_q <= EPOCH_LAST);
    if (!configured_q) begin
      // Fail-closed: nothing is admitted, no bucket credit, no window, no configuration.
      assert (tok_a2b_q == ZERO_T && tok_b2a_q == ZERO_T);
      assert (rate_a2b_q == '0 && rate_b2a_q == '0 && !uni_q && !win_q);
      assert (!a2b_accept && !b2a_accept);
    end else begin
      // Configured rates never exceed the synthesized ceilings.
      assert (rate_a2b_q <= CAP_A2B && rate_b2a_q <= CAP_B2A);
    end
    if (win_q) begin
      assert (win_left_q != '0 && win_left_q <= WIN_CYCLES);
      assert (since_q == WIN_CYCLES - win_left_q);
    end else begin
      assert (win_left_q == '0);
    end
    // Admission only with sufficient tokens; never on the closed reverse path.
    if (a2b_accept) assert (configured_q && a2b_len != '0 && tok_a2b_q >= len_a2b_fx);
    if (b2a_accept) assert (configured_q && !uni_q && b2a_len != '0 && tok_b2a_q >= len_b2a_fx);
    if (uni_q) assert (!b2a_accept);
    assert (!(a2b_accept && a2b_drop) && !(b2a_accept && b2a_drop));
  end

  always_ff @(posedge clk) begin
    if (f_past_valid && rst_n && $past(rst_n)) begin
      // Configuration is frozen once committed.
      if ($past(configured_q)) begin
        assert (configured_q && uni_q == $past(uni_q));
        assert (rate_a2b_q == $past(rate_a2b_q) && rate_b2a_q == $past(rate_b2a_q));
      end
      // A window opens only on an authenticated strobe, after the spacing has elapsed.
      if (win_q && !$past(win_q)) begin
        assert ($past(win_auth) && $past(configured_q) && ($past(since_q) >= WIN_SPACING));
      end
      // Reverse traffic in unidirectional mode always raises the alarm; alarms are sticky.
      if ($past(b2a_valid) && $past(configured_q) && $past(uni_q)) assert (rev_alert_q);
      if ($past(rev_alert_q)) assert (rev_alert_q);
      if ($past(dem_alert_q)) assert (dem_alert_q);
    end
  end

  // ---- window-duration observer (independent of win_left_q) ----
  logic [CW-1:0] f_open_len = '0;
  logic [1:0]    f_starts = 2'd0;
  always_ff @(posedge clk) begin
    if (!rst_n || !win_q) f_open_len <= '0;
    else f_open_len <= f_open_len + ONE_C;
    if (!rst_n) f_starts <= 2'd0;
    else if (win_start && f_starts != 2'd3) f_starts <= f_starts + 2'd1;
  end
  always_comb begin
    if (win_q) assert (f_open_len == WIN_CYCLES - win_left_q && f_open_len < WIN_CYCLES);
  end

  // ---- token-bucket conformance observer ----
  // From any solver-chosen start cycle (f_restart), as long as no window opens, the bytes admitted on
  // each port plus the current bucket level never exceed BURST plus the configured rate accrued since
  // the start; with rate <= CAP this bounds egress/ingress by BURST + n * CAP over every n-cycle interval.
  localparam int unsigned   FW     = TW + 16;
  localparam logic [FW-1:0] F_ZERO = '0;
  (* anyseq *) logic f_restart;
  logic          f_obs = 1'b0;
  logic [FW-1:0] f_bud_a2b = '0, f_adm_a2b = '0, f_bud_b2a = '0, f_adm_b2a = '0;
  logic [FW:0]   f_bud_a2b_n, f_bud_b2a_n;
  logic [FW-1:0] f_tok_a2b, f_tok_b2a, f_burst, f_spend_a2b, f_spend_b2a;

  assign f_tok_a2b   = {16'd0, tok_a2b_q};
  assign f_tok_b2a   = {16'd0, tok_b2a_q};
  assign f_burst     = {16'd0, BURST};
  assign f_spend_a2b = a2b_accept ? {16'd0, len_a2b_fx} : F_ZERO;
  assign f_spend_b2a = b2a_accept ? {16'd0, len_b2a_fx} : F_ZERO;
  assign f_bud_a2b_n = {1'b0, f_bud_a2b} + {{(FW + 1 - RW) {1'b0}}, rate_a2b_q};
  assign f_bud_b2a_n = {1'b0, f_bud_b2a} + {{(FW + 1 - RW) {1'b0}}, rate_b2a_q};

  always_ff @(posedge clk) begin
    if (f_restart) begin
      f_obs     <= 1'b1;
      f_bud_a2b <= f_burst;
      f_bud_b2a <= f_burst;
      f_adm_a2b <= F_ZERO;
      f_adm_b2a <= F_ZERO;
    end else begin
      f_obs     <= f_obs && !win_q && !f_bud_a2b_n[FW] && !f_bud_b2a_n[FW];
      f_bud_a2b <= f_bud_a2b_n[FW-1:0];
      f_bud_b2a <= f_bud_b2a_n[FW-1:0];
      f_adm_a2b <= f_adm_a2b + f_spend_a2b;
      f_adm_b2a <= f_adm_b2a + f_spend_b2a;
    end
  end

  always_comb begin
    if (f_obs) begin
      assert (f_adm_a2b <= f_bud_a2b && f_tok_a2b <= f_bud_a2b - f_adm_a2b);
      assert (f_adm_b2a <= f_bud_b2a && f_tok_b2a <= f_bud_b2a - f_adm_b2a);
    end
  end

  // ---- reachability (non-vacuity) ----
  always_comb begin
    cover (a2b_accept);
    cover (b2a_accept);
    cover (a2b_stall);
    cover (b2a_drop && uni_q);
    cover (win_q);
    cover (rev_alert_q);
    cover (dem_alert_q);
    cover (f_starts == 2'd2);
  end
`endif

endmodule
