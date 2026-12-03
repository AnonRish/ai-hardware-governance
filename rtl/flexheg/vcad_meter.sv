// SPDX-License-Identifier: Apache-2.0
// vcad_meter — hardware-attested active vs whole-chip-idle cycle meters (ARCHITECTURE.md §9.6; PAI Step 1 /
// Step 2.3 and Supplement C "idle compute"). Instantiated by vcad_hw_telemetry, which adds the MACed receipts.
//
// Meters are cumulative, monotonic and saturating (a utility meter, cleared only by power-on reset); the
// auditor works with differences between consecutive signed readings:
//   total_cycles             every clock cycle
//   stalled_cycles           cycles without lease authorization (compute_en = 0)
//   active_cycles[c]         cycles in which an operation of declared class c executed (exec_en) while at
//                            least one core was busy
//   whole_chip_idle_cycles   cycles in which *every* core is idle and no operation is issued, and the chip has
//                            been continuously idle for at least MIN_IDLE_WINDOW cycles (this one included).
//                            An underutilised core never counts as idle; the first MIN_IDLE_WINDOW - 1 cycles
//                            of every idle stretch are deliberately not credited (false positives preferred).
// active and idle can never increment in the same cycle (busy vs not busy), so sum(active) + idle <= total.
// All meters freeze once total_cycles saturates (2^64 - 1 cycles, ~292 years at 2 GHz), so they never wrap.
module vcad_meter #(
    parameter int unsigned NCORES          = 4,
    parameter int unsigned MIN_IDLE_WINDOW = 16
) (
    input  logic              clk,
    input  logic              rst_n,
    input  logic              compute_en,
    input  logic              exec_en,
    input  logic              wl_valid,
    input  logic [2:0]        wl_class,
    input  logic [NCORES-1:0] core_busy,
    input  logic              ckpt_change,
    output logic [63:0]       total_cycles,
    output logic [63:0]       stalled_cycles,
    output logic [63:0]       whole_chip_idle_cycles,
    output logic [7:0][63:0]  active_cycles,
    output logic [31:0]       ckpt_epoch
);

  localparam logic [63:0]   MAX64   = '1;
  localparam logic [63:0]   ONE64   = 64'd1;
  localparam int unsigned   RW      = $clog2(MIN_IDLE_WINDOW + 1);
  localparam int unsigned   CAP_I   = MIN_IDLE_WINDOW - 1;
  localparam logic [RW-1:0] RUN_CAP = CAP_I[RW-1:0];

  logic [63:0]      total_q, stalled_q, idle_q;
  logic [31:0]      epoch_q;
  logic [7:0][63:0] active_q;  // packed: class c = active_q[c]
  logic [RW-1:0]    idle_run_q;

  logic busy_any, chip_idle_now, frozen, idle_inc, active_inc;
  assign busy_any      = |core_busy;
  assign chip_idle_now = !busy_any && !wl_valid;
  assign frozen        = (total_q == MAX64);
  assign active_inc    = !frozen && exec_en && busy_any;
  assign idle_inc      = !frozen && chip_idle_now && (idle_run_q >= RUN_CAP);

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      total_q    <= '0;
      stalled_q  <= '0;
      idle_q     <= '0;
      epoch_q    <= '0;
      idle_run_q <= '0;
      active_q   <= '0;
    end else begin
      if (!frozen) begin
        total_q <= total_q + ONE64;
        if (!compute_en) stalled_q <= stalled_q + ONE64;
        if (idle_inc) idle_q <= idle_q + ONE64;
        if (active_inc) active_q[wl_class] <= active_q[wl_class] + ONE64;
      end
      if (chip_idle_now) begin
        if (idle_run_q < RUN_CAP) idle_run_q <= idle_run_q + 1'b1;
      end else begin
        idle_run_q <= '0;
      end
      if (ckpt_change && epoch_q != 32'hFFFF_FFFF) epoch_q <= epoch_q + 32'd1;
    end
  end

  assign total_cycles           = total_q;
  assign stalled_cycles         = stalled_q;
  assign whole_chip_idle_cycles = idle_q;
  assign active_cycles          = active_q;
  assign ckpt_epoch             = epoch_q;

`ifdef FORMAL
  logic f_past_valid = 1'b0;
  always_ff @(posedge clk) f_past_valid <= 1'b1;
  initial assume (!rst_n);

  // Previous-cycle copies for the temporal checks.
  logic [7:0][63:0] f_prev_active;
  logic [63:0]      f_prev_total, f_prev_stalled, f_prev_idle;
  logic             f_prev_exec, f_prev_busy, f_prev_wl, f_prev_idle_inc, f_prev_active_inc, f_prev_ce;
  logic [2:0]       f_prev_class;
  logic             f_prev_rst = 1'b0;
  always_ff @(posedge clk) begin
    f_prev_active     <= active_q;
    f_prev_total      <= total_q;
    f_prev_stalled    <= stalled_q;
    f_prev_idle       <= idle_q;
    f_prev_exec       <= exec_en;
    f_prev_busy       <= busy_any;
    f_prev_wl         <= wl_valid;
    f_prev_idle_inc   <= idle_inc;
    f_prev_active_inc <= active_inc;
    f_prev_ce         <= compute_en;
    f_prev_class      <= wl_class;
    f_prev_rst        <= rst_n;
  end

  logic f_check;
  assign f_check = f_past_valid && rst_n && f_prev_rst;

  // Which of the nine partition meters (active[0..7], idle) advanced in the last cycle.
  logic [8:0] f_adv;
  always_comb begin
    f_adv[8] = (idle_q != f_prev_idle);
    for (int c = 0; c < 8; c++) f_adv[c] = (active_q[c] != f_prev_active[c]);
  end

  // Partition theorem sum(active) + idle <= total, at production width. A direct 9-term adder tree does not
  // close under k-induction in the solver budget, so the sum is carried by formal-only running partial sums:
  // f_ps[k] = meter[0] + ... + meter[k] (meter 0..7 = active[c], meter 8 = idle). Exactly the meters that
  // advance this cycle (f_inc, at most one) advance the partial sums that contain them, so each invariant
  // f_ps[k] == f_ps[k-1] + meter[k] relates only three registers and is preserved locally.
  logic [8:0]       f_inc, f_any;
  logic [8:0][67:0] f_ps, f_m;
  always_comb begin
    for (int c = 0; c < 8; c++) f_inc[c] = active_inc && (wl_class == c[2:0]);
    f_inc[8] = idle_inc;
    f_any[0] = f_inc[0];
    for (int k = 1; k < 9; k++) f_any[k] = f_any[k-1] | f_inc[k];
    for (int c = 0; c < 8; c++) f_m[c] = {4'd0, active_q[c]};
    f_m[8] = {4'd0, idle_q};
  end
  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) f_ps <= '0;
    else for (int k = 0; k < 9; k++) f_ps[k] <= f_ps[k] + {67'd0, f_any[k]};
  end
  always_comb begin
    if (rst_n) begin
      assert ((f_inc & (f_inc - 9'd1)) == 9'd0);  // at most one partition meter advances per cycle
      assert (f_ps[0] == f_m[0]);
      for (int k = 1; k < 9; k++) assert (f_ps[k] == f_ps[k-1] + f_m[k]);
      assert (f_ps[8] <= {4'd0, total_q});         // the partition theorem
    end
  end

  always_comb begin
    if (rst_n) begin
      // Nothing wraps: no meter exceeds elapsed cycles (each bound is inductive on its own: a meter advances
      // only in a cycle in which total advances, and total stops at its maximum).
      assert (stalled_q <= total_q);
      assert (idle_q <= total_q);
      for (int c = 0; c < 8; c++) assert (active_q[c] <= total_q);
      assert (idle_run_q <= RUN_CAP);
      // (e) the idle meter can only advance in a whole-chip-idle cycle past the idle window.
      if (idle_inc) assert (!busy_any && !wl_valid && (idle_run_q >= RUN_CAP) && !active_inc);
      if (active_inc) assert (exec_en && busy_any && !idle_inc);
      // A partially busy chip is never idle.
      if (busy_any) assert (!idle_inc);
    end
    if (f_check) begin
      // (e) whole_chip_idle_cycles never increments during an active compute cycle (or any busy cycle).
      if (f_prev_exec && f_prev_busy) assert (idle_q == f_prev_idle);
      if (f_prev_busy || f_prev_wl) assert (idle_q == f_prev_idle);
      if (idle_q != f_prev_idle) assert (f_prev_idle_inc && (idle_q == f_prev_idle + ONE64));
      // Meters are monotonic and advance by at most one per cycle.
      assert (total_q >= f_prev_total && stalled_q >= f_prev_stalled && idle_q >= f_prev_idle);
      if (stalled_q != f_prev_stalled) assert (!f_prev_ce && (stalled_q == f_prev_stalled + ONE64));
      for (int c = 0; c < 8; c++) begin
        assert (active_q[c] >= f_prev_active[c]);
        if (active_q[c] != f_prev_active[c]) begin
          assert (f_prev_active_inc && (f_prev_class == c[2:0]));
          assert (active_q[c] == f_prev_active[c] + ONE64);
        end
      end
      // Per-cycle partition lemma: at most one of active[0..7] / idle advances in a cycle, and only in a cycle
      // in which total advances by exactly one.
      assert ((f_adv & (f_adv - 9'd1)) == 9'd0);
      if (f_adv != 9'd0) assert (total_q == f_prev_total + ONE64);
    end
  end

  always_comb begin
    if (rst_n) begin
      cover (idle_inc);
      cover (active_inc && wl_class == 3'd5);                            // CAPABILITIES_RND metered
      cover (busy_any && !(&core_busy) && !idle_inc && idle_run_q == '0);  // partial utilisation: not idle
      cover (idle_q == 64'd2 && active_q[0] == 64'd2);                   // idle and serving both metered
    end
  end
`endif

endmodule
