// SPDX-License-Identifier: Apache-2.0
// guaranteeable_mem_ctrl — "Guaranteeable Memory" controller for an HBM / scratchpad memory chiplet: per-region
// ownership, mandatory zeroization before any change of owner, and erasure attestation (ARCHITECTURE.md §16.2;
// the memory-chiplet abstraction of Petrie's "guaranteeable memory": the memory itself enforces who may read
// what it holds, instead of trusting the compute die).
//
// The array is NREG regions of WORDS words of DW bits. The controller owns the only path to it:
//   * ASSIGN(region, owner)  (control port, guarantee processor) succeeds only if the region is unowned, not
//     dirty and not being scrubbed, and the owner tag is non-zero;
//   * RELEASE(region)        drops the owner and schedules a full zeroization sweep of the region;
//   * a data access          is granted only to the region's current owner tag (req_owner is driven by the
//     guarantee processor, never by the host), only while the requester is authorised to execute (req_auth,
//     the lease gate's exec_en), never while any zeroization sweep runs (single write port, scrub priority) and
//     never after tamper; a write marks the region dirty; a read returns data only for a granted read;
//   * the scrub engine sweeps one region at a time, word by word, and clears the region's dirty flag only after
//     its last word is zeroed; each completed sweep increments the region's erase counter (attestation).
// Fail-closed reset: the array is NOT reset (it models DRAM / SRAM contents that survive a logic reset), so a
// controller reset — warm or partial — drops every owner and marks every region dirty and scheduled for
// zeroization: nothing written before a reset can be handed to a new owner without a sweep.
// Tamper (tamper_fused, from the lease gate) dominates: no grant, no read data, no control acknowledge (all
// combinational, so they hold even with the controller's clock enable held low), and at the next enabled edge
// every owner is dropped and every region is re-scheduled for zeroization.
// clk_en is a host-controllable clock enable (power management): with it low the controller holds every
// register; formal/guaranteeable_mem_ctrl.sby proves the properties for arbitrary clk_en and reset patterns.
module guaranteeable_mem_ctrl #(
    parameter int unsigned NREG  = 4,   // regions (power of two, >= 2)
    parameter int unsigned WORDS = 16,  // words per region (power of two, >= 2)
    parameter int unsigned DW    = 32,  // word width
    parameter int unsigned RW    = $clog2(NREG),
    parameter int unsigned AW    = $clog2(WORDS)
) (
    input  logic                 clk,
    input  logic                 rst_n,         // controller reset (warm / partial); the array is not reset
    input  logic                 clk_en,        // host clock enable: low = every register holds
    input  logic                 tamper_fused,  // from the lease gate
    // Control port (guarantee processor)
    input  logic                 ctl_valid,
    input  logic [1:0]           ctl_op,        // 1 = ASSIGN, 2 = RELEASE
    input  logic [RW-1:0]        ctl_region,
    input  logic [63:0]          ctl_owner,
    output logic                 ctl_ack,
    output logic                 ctl_nack,
    // Data port (compute side)
    input  logic                 req_valid,
    input  logic                 req_we,
    input  logic [RW-1:0]        req_region,
    input  logic [AW-1:0]        req_addr,
    input  logic [DW-1:0]        req_wdata,
    input  logic [63:0]          req_owner,     // requester tag (guarantee-processor register)
    input  logic                 req_auth,      // requester authorised to execute this cycle (exec_en)
    output logic                 req_grant,
    output logic                 rsp_valid,
    output logic [DW-1:0]        rsp_rdata,
    // Status / attestation
    output logic [NREG-1:0]      owned,
    output logic [NREG-1:0]      dirty,
    output logic [NREG-1:0]      scrub_pending,
    output logic [NREG-1:0]      attest_clean,  // unowned, swept, not dirty: may be assigned
    output logic [32*NREG-1:0]   erase_count,   // completed zeroization sweeps per region (region r at 32*r)
    output logic                 scrub_busy
);

  localparam logic [1:0]    OP_ASSIGN  = 2'd1;
  localparam logic [1:0]    OP_RELEASE = 2'd2;
  localparam int unsigned   NW         = NREG * WORDS;
  localparam int unsigned   IW         = RW + AW;
  localparam int unsigned   LASTW_I    = WORDS - 1;
  localparam logic [AW-1:0] LASTW      = LASTW_I[AW-1:0];
  localparam logic [AW-1:0] PTR_ONE    = AW'(1'b1);

  // ---------------------------------------------------------------------------------------------------
  // State. mem_q has no reset: it is the memory itself.
  // ---------------------------------------------------------------------------------------------------
  logic [DW-1:0]          mem_q [NW];
  logic [NREG-1:0]        own_q, dirty_q, scrub_q;
  logic [NREG-1:0][63:0]  owner_q;   // packed: region r = owner_q[r]
  logic [NREG-1:0][31:0]  ecount_q;
  logic            sact_q;   // the scrub engine is sweeping region sreg_q
  logic [RW-1:0]   sreg_q;
  logic [AW-1:0]   ptr_q;
  logic            rvalid_q;
  logic [DW-1:0]   rdata_q;

  // ---------------------------------------------------------------------------------------------------
  // Control port
  // ---------------------------------------------------------------------------------------------------
  logic ctl_assign, ctl_release, assign_ok, release_ok;
  assign ctl_assign  = ctl_valid && (ctl_op == OP_ASSIGN);
  assign ctl_release = ctl_valid && (ctl_op == OP_RELEASE);
  assign assign_ok   = clk_en && ctl_assign && !tamper_fused && !own_q[ctl_region] && !dirty_q[ctl_region] &&
                       !scrub_q[ctl_region] && (ctl_owner != 64'd0);
  assign release_ok  = clk_en && ctl_release && !tamper_fused && own_q[ctl_region];
  assign ctl_ack     = assign_ok || release_ok;
  assign ctl_nack    = ctl_valid && !ctl_ack;

  // ---------------------------------------------------------------------------------------------------
  // Data port: owner-only, authorised-only, never during a sweep, never after tamper
  // ---------------------------------------------------------------------------------------------------
  logic [IW-1:0] req_idx, scrub_idx;
  assign req_idx   = {req_region, req_addr};
  assign scrub_idx = {sreg_q, ptr_q};
  assign req_grant = clk_en && req_valid && req_auth && !tamper_fused && !sact_q && own_q[req_region] &&
                     !scrub_q[req_region] && (owner_q[req_region] == req_owner);

  // Scrub engine: lowest pending region first.
  logic          pick_any;
  logic [RW-1:0] pick_reg;
  always_comb begin
    pick_any = 1'b0;
    pick_reg = '0;
    for (int unsigned r = NREG; r > 0; r--) begin
      if (scrub_q[r - 1]) begin
        pick_any = 1'b1;
        pick_reg = RW'(r - 1);
      end
    end
  end

  logic sweep_done;
  assign sweep_done = sact_q && (ptr_q == LASTW);

  // The memory: one write port, the scrub engine has priority (data accesses are not granted while it runs).
  // No reset term: during a controller reset sact_q is low and nothing is owned, so nothing is written.
  always_ff @(posedge clk) begin
    if (clk_en) begin
      if (sact_q) mem_q[scrub_idx] <= '0;
      else if (req_grant && req_we) mem_q[req_idx] <= req_wdata;
    end
  end

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      own_q    <= '0;
      dirty_q  <= '1;  // contents unknown after a reset: treated as sensitive
      scrub_q  <= '1;  // ... and swept before any assignment
      sact_q   <= 1'b0;
      sreg_q   <= '0;
      ptr_q    <= '0;
      rvalid_q <= 1'b0;
      rdata_q  <= '0;
      owner_q  <= '0;
      ecount_q <= '0;
    end else if (clk_en) begin
      // Read response (registered, one cycle after the grant).
      rvalid_q <= req_grant && !req_we;
      rdata_q  <= (req_grant && !req_we) ? mem_q[req_idx] : '0;
      if (req_grant && req_we) dirty_q[req_region] <= 1'b1;
      // Scrub engine.
      if (sact_q) begin
        if (sweep_done) begin
          sact_q           <= 1'b0;
          ptr_q            <= '0;
          scrub_q[sreg_q]  <= 1'b0;
          dirty_q[sreg_q]  <= 1'b0;
          ecount_q[sreg_q] <= ecount_q[sreg_q] + 32'd1;
        end else begin
          ptr_q <= ptr_q + PTR_ONE;
        end
      end else if (pick_any) begin
        sact_q <= 1'b1;
        sreg_q <= pick_reg;
        ptr_q  <= '0;
      end
      // Ownership changes.
      if (assign_ok) begin
        own_q[ctl_region]   <= 1'b1;
        owner_q[ctl_region] <= ctl_owner;
      end
      if (release_ok) begin
        own_q[ctl_region]   <= 1'b0;
        owner_q[ctl_region] <= '0;
        scrub_q[ctl_region] <= 1'b1;  // always swept, even if never written
        dirty_q[ctl_region] <= 1'b1;
      end
      // Tamper: drop every owner and schedule every region that is owned or dirty (overrides everything above).
      // A region whose sweep completes in this cycle is not re-scheduled, so the engine works through every
      // region once instead of re-sweeping the lowest one forever.
      if (tamper_fused) begin
        own_q    <= '0;
        owner_q  <= '0;
        rvalid_q <= 1'b0;
        rdata_q  <= '0;
        for (int unsigned r = 0; r < NREG; r++) begin
          if ((own_q[r] || dirty_q[r]) && !(sweep_done && (sreg_q == RW'(r)))) begin
            scrub_q[r] <= 1'b1;
            dirty_q[r] <= 1'b1;
          end
        end
      end
    end
  end

  assign rsp_valid     = rvalid_q && !tamper_fused;
  assign rsp_rdata     = (rvalid_q && !tamper_fused) ? rdata_q : '0;
  assign owned         = own_q;
  assign dirty         = dirty_q;
  assign scrub_pending = scrub_q;
  assign attest_clean  = ~own_q & ~dirty_q & ~scrub_q;
  assign scrub_busy    = sact_q;
  for (genvar g = 0; g < NREG; g++) begin : g_ecount
    assign erase_count[32*g +: 32] = ecount_q[g];
  end

`ifdef FORMAL
  // ---------------------------------------------------------------------------------------------------
  // Contract (specs/gov_contracts.json, GM.*). Input assumptions are assertions when composed (GOV_COMPOSED):
  // there the lease gate's own proof must establish them.
  // ---------------------------------------------------------------------------------------------------
  logic f_past_valid = 1'b0, f_tamper_seen = 1'b0;
  always_ff @(posedge clk) begin
    f_past_valid  <= 1'b1;
    f_tamper_seen <= tamper_fused;
  end
  // GM.A1: tamper_fused never falls (the gate's always-on latch + fuse). Standalone it is assumed; composed
  // (GOV_COMPOSED, formal/gov_compose.sby) it is asserted, i.e. discharged by the gate's own guarantee.
`ifdef GOV_COMPOSED
  always_comb if (f_past_valid && f_tamper_seen) assert (tamper_fused);
`else
  initial assume (!rst_n);
  always_comb if (f_past_valid && f_tamper_seen) assume (tamper_fused);
`endif

  // A symbolic word of the array (any region, any address) observed by every property below.
  (* anyconst *) logic [RW-1:0] f_r;
  (* anyconst *) logic [AW-1:0] f_a;
  logic [IW-1:0] f_idx;
  assign f_idx = {f_r, f_a};

  always_comb begin
    if (rst_n) begin
      // Inductive strengthening: a region that is not dirty holds only zeros; words already swept are zero;
      // the engine only sweeps a pending region; owned regions are never pending; an unowned region that is not
      // pending is clean; an owned region has a non-zero tag.
      if (!dirty_q[f_r]) assert (mem_q[f_idx] == '0);
      if (sact_q && (sreg_q == f_r) && (f_a < ptr_q)) assert (mem_q[f_idx] == '0);
      if (sact_q) assert (scrub_q[sreg_q] && dirty_q[sreg_q]);
      for (int unsigned r = 0; r < NREG; r++) begin
        if (own_q[r]) assert (!scrub_q[r] && (owner_q[r] != 64'd0));
        if (!own_q[r] && !scrub_q[r]) assert (!dirty_q[r]);
        if (!own_q[r]) assert (owner_q[r] == 64'd0);
        if (scrub_q[r]) assert (dirty_q[r]);
      end
      // GM.G1 (C2): a region is handed to a new owner only when every one of its words is zero.
      if (assign_ok && (ctl_region == f_r)) assert (mem_q[f_idx] == '0);
      if (attest_clean[f_r]) assert (mem_q[f_idx] == '0);
      // GM.G2: only the current owner, only while authorised, never during a sweep, never after tamper.
      if (req_grant) begin
        assert (own_q[req_region] && (owner_q[req_region] == req_owner) && req_auth && !tamper_fused);
        assert (!scrub_q[req_region] && !sact_q && clk_en);
      end
      // GM.G3 (C3): tamper dominates the data and control ports, combinationally.
      if (tamper_fused) assert (!req_grant && !ctl_ack && !rsp_valid && (rsp_rdata == '0));
      // GM.G4: no read data without a granted read.
      if (rsp_rdata != '0) assert (rsp_valid);
    end
  end

  // Temporal checks use explicit previous-cycle copies (as in vcad_meter), checked combinationally, so that an
  // asynchronous reset anywhere in a trace is handled exactly (async2sync).
  logic                  f_prev_rst = 1'b0;
  logic                  f_prev_tamper, f_prev_clk_en, f_prev_sweep_done, f_prev_grant, f_prev_we, f_prev_release;
  logic [RW-1:0]         f_prev_sreg, f_prev_req_region, f_prev_ctl_region;
  logic [NREG-1:0]       f_prev_dirty, f_prev_own, f_prev_scrub;
  logic [AW-1:0]         f_prev_ptr;
  logic [NREG-1:0][31:0] f_prev_ecount;
  always_ff @(posedge clk) begin
    f_prev_rst        <= rst_n;
    f_prev_tamper     <= tamper_fused;
    f_prev_clk_en     <= clk_en;
    f_prev_sweep_done <= sweep_done;
    f_prev_grant      <= req_grant;
    f_prev_we         <= req_we;
    f_prev_release    <= release_ok;
    f_prev_sreg       <= sreg_q;
    f_prev_req_region <= req_region;
    f_prev_ctl_region <= ctl_region;
    f_prev_dirty      <= dirty_q;
    f_prev_own        <= own_q;
    f_prev_scrub      <= scrub_q;
    f_prev_ptr        <= ptr_q;
    f_prev_ecount     <= ecount_q;
  end

  always_comb begin
    if (f_past_valid && rst_n && f_prev_rst) begin
      // GM.G3: after a tamper (at the next enabled edge) no region is owned.
      if (f_prev_tamper && f_prev_clk_en) assert (own_q == '0);
      // GM.G5: erase counters only advance by one, at the end of a full sweep of that region.
      if (ecount_q[f_r] != f_prev_ecount[f_r]) begin
        assert (f_prev_sweep_done && f_prev_clk_en && (f_prev_sreg == f_r));
        assert (ecount_q[f_r] == f_prev_ecount[f_r] + 32'd1);
      end
      // GM.G6: a clean region becomes dirty only by a granted write to it or its release (or tamper).
      if (dirty_q[f_r] && !f_prev_dirty[f_r] && !f_prev_tamper) begin
        assert ((f_prev_grant && f_prev_we && (f_prev_req_region == f_r)) ||
                (f_prev_release && (f_prev_ctl_region == f_r)));
      end
      // The clock enable freezes the controller.
      if (!f_prev_clk_en) begin
        assert ((own_q == f_prev_own) && (scrub_q == f_prev_scrub) && (dirty_q == f_prev_dirty));
        assert ((ptr_q == f_prev_ptr) && (ecount_q == f_prev_ecount));
      end
    end
    // GM.G7 (partial reset): right after a controller reset every region is unowned, dirty and pending.
    if (f_past_valid && rst_n && !f_prev_rst) assert ((own_q == '0) && (dirty_q == '1) && (scrub_q == '1));
  end

  // Non-vacuity: assign -> write -> release -> sweep -> reassign to another owner; tamper while owned; a reset
  // in the middle of a sweep followed by a completed sweep.
  logic        f_wrote = 1'b0, f_released = 1'b0, f_swept = 1'b0, f_reset_mid_sweep = 1'b0;
  logic        f_prev_sweeping = 1'b0;
  logic [63:0] f_first_owner = '0;
  always_ff @(posedge clk) begin
    f_prev_sweeping <= rst_n && sact_q;
    if (assign_ok && (ctl_region == f_r) && (f_first_owner == 64'd0)) f_first_owner <= ctl_owner;
    if (req_grant && req_we && (req_region == f_r) && (req_wdata != '0)) f_wrote <= 1'b1;
    if (release_ok && (ctl_region == f_r) && f_wrote) f_released <= 1'b1;
    if (sweep_done && (sreg_q == f_r) && f_released) f_swept <= 1'b1;
    if (!rst_n && f_prev_sweeping) f_reset_mid_sweep <= 1'b1;  // a reset arrived while a sweep was running
  end
  always_comb begin
    if (rst_n) begin
      cover (assign_ok && (ctl_region == f_r) && f_swept && (ctl_owner != f_first_owner));
      cover (tamper_fused && (own_q != '0));
      cover (f_reset_mid_sweep && sweep_done);
      cover (rsp_valid && (rsp_rdata != '0));
    end
  end
`endif

endmodule
