// SPDX-License-Identifier: Apache-2.0
// link_latency_floor — MIRI26 Art. VII.4(a) latency restriction on an inter-chip link.
//
// VII.4(a) lets the Coalition Technical Body restrict "bandwidth and latency between chips". Bandwidth is
// pod_rate_limiter's job; this block enforces a latency *floor*: every word that enters is released exactly
// `delay` cycles later — never earlier — in order and unmodified. MIRI26 gives no number, so the delay is
// configuration: committed once per reset by the guarantee processor, clamped to [1, MAX_DELAY] and frozen.
// Fail-closed: until the delay is committed the link is shut (in_ready = 0, nothing leaves). The link never
// back-pressures once configured (in_ready = 1), so the block adds latency without dropping words. Words
// offered while in_ready = 0 are not accepted (the sender must hold them).
module link_latency_floor #(
    parameter int unsigned W         = 32,
    parameter int unsigned MAX_DELAY = 16
) (
    input  logic                             clk,
    input  logic                             rst_n,
    input  logic                             cfg_valid,
    input  logic [$clog2(MAX_DELAY + 1)-1:0] cfg_delay,
    input  logic                             in_valid,
    input  logic [W-1:0]                     in_data,
    output logic                             in_ready,
    output logic                             out_valid,
    output logic [W-1:0]                     out_data,
    output logic                             configured,
    output logic [$clog2(MAX_DELAY + 1)-1:0] delay
);

  localparam int unsigned   DW   = $clog2(MAX_DELAY + 1);
  localparam int unsigned   TW   = (MAX_DELAY > 1) ? $clog2(MAX_DELAY) : 1;  // stage-index width
  localparam logic [DW-1:0] MAXD = MAX_DELAY[DW-1:0];
  localparam logic [DW-1:0] ONE  = {{(DW - 1) {1'b0}}, 1'b1};

  logic                        cfg_q;
  logic [DW-1:0]               delay_q;
  logic [MAX_DELAY-1:0]        v_q;  // stage k holds the word that entered k + 1 cycles ago
  logic [MAX_DELAY-1:0][W-1:0] d_q;
  logic [TW-1:0]               tap;  // output stage: delay_q in [1, MAX_DELAY], so tap in [0, MAX_DELAY - 1]
  logic                        accept;

  assign tap    = TW'(delay_q - ONE);
  assign accept = cfg_q && in_valid;

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      cfg_q   <= 1'b0;
      delay_q <= ONE;
      v_q     <= '0;
      d_q     <= '0;
    end else if (!cfg_q) begin
      if (cfg_valid) begin
        cfg_q   <= 1'b1;
        delay_q <= (cfg_delay == '0) ? ONE : ((cfg_delay > MAXD) ? MAXD : cfg_delay);
      end
    end else begin
      for (int k = MAX_DELAY - 1; k > 0; k--) begin
        v_q[k] <= v_q[k-1];
        d_q[k] <= d_q[k-1];
      end
      v_q[0] <= accept;
      d_q[0] <= accept ? in_data : '0;
    end
  end

  assign in_ready   = cfg_q;
  assign out_valid  = cfg_q && v_q[tap];
  assign out_data   = out_valid ? d_q[tap] : '0;
  assign configured = cfg_q;
  assign delay      = delay_q;

`ifdef FORMAL
  logic f_past_valid = 1'b0;
  always_ff @(posedge clk) f_past_valid <= 1'b1;
  initial assume (!rst_n);

  // Watch one solver-chosen word. A formal-only marker travels with it through a mirror of the pipeline;
  // f_age counts the cycles since it entered (1 in the cycle after its entry edge).
  (* anyseq *) logic f_pick;
  logic [MAX_DELAY-1:0] f_mark;
  logic                 f_armed, f_seen;
  logic [DW:0]          f_age;
  logic [W-1:0]         f_word;
  logic                 f_arm;
  assign f_arm = accept && f_pick && !f_armed;

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      f_mark  <= '0;
      f_armed <= 1'b0;
      f_seen  <= 1'b0;
      f_age   <= '0;
      f_word  <= '0;
    end else begin
      if (cfg_q) begin
        for (int k = MAX_DELAY - 1; k > 0; k--) f_mark[k] <= f_mark[k-1];
        f_mark[0] <= f_arm;
      end
      if (f_arm) begin
        f_armed <= 1'b1;
        f_word  <= in_data;
        f_age   <= {{DW{1'b0}}, 1'b1};
      end else if (f_armed && f_age != '1) begin
        f_age <= f_age + 1'b1;
      end
      if (out_valid && f_mark[tap]) f_seen <= 1'b1;
    end
  end

  logic [MAX_DELAY-1:0] f_expect;
  always_comb begin
    f_expect = '0;
    for (int unsigned k = 0; k < MAX_DELAY; k++) f_expect[k] = f_armed && (f_age == (DW + 1)'(k + 1));
  end

  always_comb begin
    if (rst_n) begin
      // Fail-closed until configured; once configured the delay lies in [1, MAX_DELAY].
      if (!cfg_q) assert (v_q == '0 && !out_valid && !in_ready && !f_armed && f_mark == '0);
      else assert (delay_q >= ONE && delay_q <= MAXD);
      // The watched word sits in exactly the stage its age says, valid and unmodified.
      assert (f_mark == f_expect);
      for (int unsigned k = 0; k < MAX_DELAY; k++) begin
        if (f_mark[k]) assert (v_q[k] && d_q[k] == f_word);
      end
      // Latency floor: the watched word leaves exactly `delay` cycles after it entered — never earlier.
      if (out_valid && f_mark[tap]) assert (f_age == {1'b0, delay_q} && out_data == f_word);
      if (f_armed && f_age == {1'b0, delay_q}) assert (out_valid && out_data == f_word);
      // Once delivered it is strictly older than the delay (so it was never delivered early).
      if (f_seen) assert (f_armed && f_age > {1'b0, delay_q});
      // Nothing invalid is ever emitted as data.
      if (!out_valid) assert (out_data == '0);
    end
  end

  always_ff @(posedge clk) begin
    if (f_past_valid && rst_n && $past(rst_n) && $past(cfg_q)) begin
      assert (cfg_q && delay_q == $past(delay_q));  // configuration frozen until reset
    end
  end

  always_comb begin
    if (rst_n) begin
      cover (f_seen && delay_q == ONE);
      cover (f_seen && delay_q == MAXD);
      cover (out_valid && v_q == '1);  // a fully loaded pipeline drains at line rate
    end
  end
`endif

endmodule
