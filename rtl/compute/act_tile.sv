// SPDX-License-Identifier: Apache-2.0
// act_tile - reference compute tile with hardware activity counters (Extension F, ARCHITECTURE.md §18).
//
// A small but complete tile: LANES signed DW-bit MAC lanes with ACCW-bit accumulators, a weight register, a
// single-owner local SRAM of 2^AW words (one word = LANES operands; one read and one write port), and one
// interconnect port (a flit is one word). The instruction port belongs to the (untrusted) scheduler; an operation
// executes only in a cycle in which the lease gate's exec_en is set.
//
//   NOP            -
//   LDW  a         W <- SRAM[a]                                    read
//   MAC  a         acc[i] += W[i] * SRAM[a][i]                     read, LANES MACs
//   MACI d         acc[i] += W[i] * d[i]   (streamed operand)      LANES MACs
//   ST   a         SRAM[a] <- top(acc); acc <- 0                   write
//   UPD  a         SRAM[a][i] <- SRAM[a][i] - top(acc[i]); acc<-0  read + write (weight update)
//   SEND           flit out <- top(acc); acc <- 0                  flit; stalls without fo_ready
//   RECV a         SRAM[a] <- flit in                              flit + write; stalls without fi_valid
//
// Counters (cumulative, monotonic, cleared only by reset, attested by act_telemetry in ACT1 receipts):
//   total_cycles            every clock cycle
//   active_cycles           cycles in which an operation other than NOP executed
//   whole_chip_idle_cycles  cycles with no operation presented, once the tile has been continuously idle for at
//                           least MIN_IDLE_WINDOW cycles (this one included) - the vcad_meter rule; exactly the
//                           cycles in which the datapath clock is gated (clk_gate_en = 0)
//   sram_reads / sram_writes  executed LDW / MAC / UPD reads and ST / UPD / RECV writes
//   interconnect_flits      executed SEND / RECV
//   mac_ops                 LANES per executed MAC / MACI (saturating)
//   stall_cycles            cycles in which a presented operation is blocked by interconnect back-pressure
// An executing, a stalled and an idle-credited cycle are mutually exclusive, so active + idle + stall <= total.
// All counters freeze once total_cycles saturates, and mac_ops saturates on its own, so none ever wraps.
module act_tile #(
    parameter int unsigned LANES           = 4,
    parameter int unsigned DW              = 8,
    parameter int unsigned AW              = 5,
    parameter int unsigned MIN_IDLE_WINDOW = 8
) (
    input  logic                clk,
    input  logic                rst_n,
    input  logic                exec_en,
    // Instruction port (scheduler)
    input  logic                op_valid,
    input  logic [2:0]          op_code,
    input  logic [AW-1:0]       op_addr,
    input  logic [LANES*DW-1:0] op_data,
    output logic                op_ready,
    // Interconnect
    output logic                fo_valid,
    output logic [LANES*DW-1:0] fo_data,
    input  logic                fo_ready,
    input  logic                fi_valid,
    input  logic [LANES*DW-1:0] fi_data,
    output logic                fi_ready,
    // Power management: the datapath clock-gate enable
    output logic                clk_gate_en,
    // Activity counters
    output logic [63:0]         total_cycles,
    output logic [63:0]         active_cycles,
    output logic [63:0]         whole_chip_idle_cycles,
    output logic [63:0]         sram_reads,
    output logic [63:0]         sram_writes,
    output logic [63:0]         interconnect_flits,
    output logic [63:0]         mac_ops,
    output logic [63:0]         stall_cycles
);

  localparam int unsigned WW    = LANES * DW;
  localparam int unsigned ACCW  = 2 * DW + 4;
  localparam int unsigned NW    = 1 << AW;
  localparam int unsigned RW    = $clog2(MIN_IDLE_WINDOW + 1);
  localparam int unsigned CAP_I = MIN_IDLE_WINDOW - 1;

  localparam logic [2:0]    OP_NOP  = 3'd0;
  localparam logic [2:0]    OP_LDW  = 3'd1;
  localparam logic [2:0]    OP_MAC  = 3'd2;
  localparam logic [2:0]    OP_MACI = 3'd3;
  localparam logic [2:0]    OP_ST   = 3'd4;
  localparam logic [2:0]    OP_UPD  = 3'd5;
  localparam logic [2:0]    OP_SEND = 3'd6;
  localparam logic [2:0]    OP_RECV = 3'd7;
  localparam logic [63:0]   MAX64   = '1;
  localparam logic [63:0]   ONE64   = 64'd1;
  localparam logic [63:0]   LANES64 = 64'(LANES);
  localparam logic [RW-1:0] RUN_CAP = CAP_I[RW-1:0];

  // ---------------------------------------------------------------------------------------------------
  // Issue: an operation executes when presented, enabled by the gate and not blocked by the interconnect
  // ---------------------------------------------------------------------------------------------------
  logic go, can, exec, stall, chip_idle_now, frozen, idle_inc;
  assign go = op_valid && exec_en;
  always_comb begin
    case (op_code)
      OP_SEND: can = fo_ready;
      OP_RECV: can = fi_valid;
      default: can = 1'b1;
    endcase
  end
  assign exec          = go && can && (op_code != OP_NOP);
  assign stall         = go && !can;
  assign op_ready      = go && can;
  assign chip_idle_now = !op_valid;

  logic is_rd, is_wr, is_flit, is_mac;
  assign is_rd   = (op_code == OP_LDW) || (op_code == OP_MAC) || (op_code == OP_UPD);
  assign is_wr   = (op_code == OP_ST) || (op_code == OP_UPD) || (op_code == OP_RECV);
  assign is_flit = (op_code == OP_SEND) || (op_code == OP_RECV);
  assign is_mac  = (op_code == OP_MAC) || (op_code == OP_MACI);

  // ---------------------------------------------------------------------------------------------------
  // Datapath (clock-gated domain: mem_q, w_q, acc_q change only in executing cycles)
  // ---------------------------------------------------------------------------------------------------
  logic [NW-1:0][WW-1:0]      mem_q;
  logic [WW-1:0]              w_q;  // lane i = w_q[DW*i +: DW]
  logic [LANES-1:0][ACCW-1:0] acc_q;
  logic [WW-1:0]              rd, src, top_acc, upd;
  logic [LANES-1:0][ACCW-1:0] acc_next;

  assign rd  = mem_q[op_addr];
  assign src = (op_code == OP_MACI) ? op_data : rd;
  for (genvar i = 0; i < LANES; i++) begin : g_lane
    logic signed [DW-1:0]   wi, xi;
    logic signed [2*DW-1:0] prod;
    logic [ACCW-1:0]        prod_ext;
    assign wi                  = $signed(w_q[DW*i +: DW]);
    assign xi                  = $signed(src[DW*i +: DW]);
    assign prod                = wi * xi;
    assign prod_ext            = $unsigned(ACCW'(prod));  // sign-extended product, two's complement
    assign acc_next[i]         = acc_q[i] + prod_ext;
    assign top_acc[DW*i +: DW] = acc_q[i][ACCW-1 -: DW];
    assign upd[DW*i +: DW]     = rd[DW*i +: DW] - acc_q[i][ACCW-1 -: DW];
  end

  assign fo_valid = go && (op_code == OP_SEND);
  assign fo_data  = top_acc;
  assign fi_ready = go && (op_code == OP_RECV);

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      w_q   <= '0;
      acc_q <= '0;
    end else if (exec) begin
      case (op_code)
        OP_LDW:                    w_q   <= rd;
        OP_MAC, OP_MACI:           acc_q <= acc_next;
        OP_ST, OP_UPD, OP_SEND:    acc_q <= '0;
        default: ;
      endcase
    end
  end

  // SRAM contents survive a logic reset (no reset term), as a real macro's would. Nothing executes while the
  // node is in reset in the composed system: the lease gate shares the warm reset and holds exec_en low there.
  always_ff @(posedge clk) begin
    if (exec && is_wr) begin
      case (op_code)
        OP_ST:   mem_q[op_addr] <= top_acc;
        OP_UPD:  mem_q[op_addr] <= upd;
        default: mem_q[op_addr] <= fi_data;  // OP_RECV
      endcase
    end
  end

  // ---------------------------------------------------------------------------------------------------
  // Activity counters (always-on domain)
  // ---------------------------------------------------------------------------------------------------
  logic [63:0]   total_q, active_q, idle_q, reads_q, writes_q, flits_q, macs_q, stalls_q;
  logic [RW-1:0] idle_run_q;

  assign frozen   = (total_q == MAX64);
  assign idle_inc = !frozen && chip_idle_now && (idle_run_q >= RUN_CAP);

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      total_q    <= '0;
      active_q   <= '0;
      idle_q     <= '0;
      reads_q    <= '0;
      writes_q   <= '0;
      flits_q    <= '0;
      macs_q     <= '0;
      stalls_q   <= '0;
      idle_run_q <= '0;
    end else begin
      if (!frozen) begin
        total_q <= total_q + ONE64;
        if (exec) active_q <= active_q + ONE64;
        if (idle_inc) idle_q <= idle_q + ONE64;
        if (stall) stalls_q <= stalls_q + ONE64;
        if (exec && is_rd) reads_q <= reads_q + ONE64;
        if (exec && is_wr) writes_q <= writes_q + ONE64;
        if (exec && is_flit) flits_q <= flits_q + ONE64;
        if (exec && is_mac) macs_q <= (macs_q > MAX64 - LANES64) ? MAX64 : macs_q + LANES64;
      end
      if (chip_idle_now) begin
        if (idle_run_q < RUN_CAP) idle_run_q <= idle_run_q + 1'b1;
      end else begin
        idle_run_q <= '0;
      end
    end
  end

  assign clk_gate_en            = !idle_inc;
  assign total_cycles           = total_q;
  assign active_cycles          = active_q;
  assign whole_chip_idle_cycles = idle_q;
  assign sram_reads             = reads_q;
  assign sram_writes            = writes_q;
  assign interconnect_flits     = flits_q;
  assign mac_ops                = macs_q;
  assign stall_cycles           = stalls_q;

`ifdef FORMAL
  // ---------------------------------------------------------------------------------------------------
  // Counter contract (formal/act_tile.sby): gate dominance, partition, per-event bounds, monotonicity, no
  // wrap, idle credit only past the window, clock gating functionally safe.
  // ---------------------------------------------------------------------------------------------------
  logic f_past_valid = 1'b0;
  always_ff @(posedge clk) f_past_valid <= 1'b1;
  initial assume (!rst_n);

  logic [63:0]                f_prev_total, f_prev_active, f_prev_idle, f_prev_reads, f_prev_writes;
  logic [63:0]                f_prev_flits, f_prev_macs, f_prev_stalls;
  logic                       f_prev_rst = 1'b0, f_prev_gated = 1'b0;
  logic [NW-1:0][WW-1:0]      f_prev_mem;
  logic [WW-1:0]              f_prev_w;
  logic [LANES-1:0][ACCW-1:0] f_prev_acc;
  logic [RW-1:0]              f_prev_run;
  always_ff @(posedge clk) begin
    f_prev_rst    <= rst_n;
    f_prev_total  <= total_q;
    f_prev_active <= active_q;
    f_prev_idle   <= idle_q;
    f_prev_reads  <= reads_q;
    f_prev_writes <= writes_q;
    f_prev_flits  <= flits_q;
    f_prev_macs   <= macs_q;
    f_prev_stalls <= stalls_q;
    f_prev_gated  <= !clk_gate_en;
    f_prev_mem    <= mem_q;
    f_prev_w      <= w_q;
    f_prev_acc    <= acc_q;
    f_prev_run    <= idle_run_q;
  end

  // Wide sums: the bounds below are exact (no 64-bit wrap in the checks themselves).
  logic [65:0] f_partition, f_lane_bound;
  assign f_partition  = 66'(active_q) + 66'(idle_q) + 66'(stalls_q);
  assign f_lane_bound = 66'(active_q) * 66'(LANES);

  always_comb begin
    // Nothing executes, stalls or hands out a flit without the lease gate.
    if (exec || stall || op_ready || fo_valid || fi_ready) assert (exec_en);
    if (rst_n) begin
      assert (!(exec && stall) && !(exec && idle_inc) && !(stall && idle_inc));
      assert (f_partition <= 66'(total_q));
      assert ((reads_q <= active_q) && (writes_q <= active_q) && (flits_q <= active_q));
      assert (66'(macs_q) <= f_lane_bound);
      assert (idle_run_q <= RUN_CAP);
      if (!clk_gate_en) assert (!exec && !stall && !op_valid);
    end
    if (f_past_valid && rst_n && f_prev_rst) begin
      // Monotonic, and frozen once total saturates.
      assert ((total_q >= f_prev_total) && (active_q >= f_prev_active) && (idle_q >= f_prev_idle));
      assert ((reads_q >= f_prev_reads) && (writes_q >= f_prev_writes) && (flits_q >= f_prev_flits));
      assert ((macs_q >= f_prev_macs) && (stalls_q >= f_prev_stalls));
      if (f_prev_total == MAX64) begin
        assert ((total_q == f_prev_total) && (active_q == f_prev_active) && (idle_q == f_prev_idle));
        assert ((reads_q == f_prev_reads) && (writes_q == f_prev_writes) && (flits_q == f_prev_flits));
        assert ((macs_q == f_prev_macs) && (stalls_q == f_prev_stalls));
      end
      // Idle is credited only after MIN_IDLE_WINDOW - 1 idle cycles in a row (the run counter's history).
      if (idle_q != f_prev_idle) assert (f_prev_run >= RUN_CAP);
      // Clock gating is functionally safe: no datapath state changes across a gated cycle.
      if (f_prev_gated) assert ((mem_q == f_prev_mem) && (w_q == f_prev_w) && (acc_q == f_prev_acc));
    end
  end

  // Non-vacuity: every operation executes, the interconnect stalls, idle is credited and an operation
  // resumes right after a gated stretch.
  logic f_seen_gated = 1'b0;
  always_ff @(posedge clk) if (!clk_gate_en) f_seen_gated <= 1'b1;
  always_comb begin
    if (rst_n) begin
      cover (exec && (op_code == OP_LDW));
      cover (exec && (op_code == OP_MAC));
      cover (exec && (op_code == OP_MACI));
      cover (exec && (op_code == OP_ST));
      cover (exec && (op_code == OP_UPD));
      cover (exec && (op_code == OP_SEND));
      cover (exec && (op_code == OP_RECV));
      cover (stall);
      cover (idle_inc);
      cover (f_seen_gated && exec);
    end
  end
`endif

endmodule
